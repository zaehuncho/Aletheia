#![cfg(all(target_os = "windows", target_env = "msvc"))]

#[path = "../../test-support/corpus.rs"]
mod corpus;
#[path = "../../test-support/msvc.rs"]
mod msvc;

use aletheia_core::analysis::AnalysisSnapshot;
use aletheia_core::ir::{
    calls::CallSite,
    frame::{AccessKind, Analysis, IncomingBits, StackRegion},
};
use aletheia_core::pe::function_catalog::FunctionSource;
use pdb::{FallibleIterator, IdData, IdIndex, PrimitiveKind, TypeData, TypeFinder, TypeIndex};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    path::Path,
};

const VECTORCALL: u8 = 0x18;
const NOTYPE: TypeIndex = TypeIndex(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ValueType {
    Integer(u32),
    Float(u32),
    Vector128,
    Aggregate(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Place {
    Gpr(u8),
    Xmm(u8),
    Stack(u8),
}

impl Place {
    fn position(self) -> u8 {
        match self {
            Self::Gpr(position) | Self::Xmm(position) | Self::Stack(position) => position,
        }
    }
}

#[derive(Debug)]
struct Signature {
    name: String,
    args: Vec<ValueType>,
    convention: u8,
    has_this: bool,
    has_sret: bool,
    cxx_return_udt: bool,
    variadic: bool,
}

impl Signature {
    fn locations(&self) -> BTreeMap<Place, u32> {
        let implicit = [self.has_this, self.has_sret]
            .into_iter()
            .filter(|needed| *needed)
            .map(|_| ValueType::Integer(64));
        implicit
            .chain(self.args.iter().copied())
            .enumerate()
            .map(|(index, ty)| {
                let position = u8::try_from(index + 1).unwrap();
                let vector_slot = if self.convention == VECTORCALL { 6 } else { 4 };
                match ty {
                    ValueType::Float(bits) if position <= vector_slot => {
                        (Place::Xmm(position), bits)
                    }
                    ValueType::Vector128
                        if self.convention == VECTORCALL && position <= vector_slot =>
                    {
                        (Place::Xmm(position), 128)
                    }
                    _ => {
                        let bits = match ty {
                            ValueType::Integer(bits) | ValueType::Float(bits) => bits,
                            ValueType::Aggregate(bits @ (8 | 16 | 32 | 64)) => bits,
                            ValueType::Aggregate(_) | ValueType::Vector128 => 64,
                        };
                        let place = if position <= 4 {
                            Place::Gpr(position)
                        } else {
                            Place::Stack(position)
                        };
                        (place, bits)
                    }
                }
            })
            .collect()
    }

    fn check_fixture(&self) {
        assert_eq!(self.has_this, self.name.starts_with("AbiMember::"));
        assert_eq!(
            self.has_sret,
            matches!(self.name.as_str(), "abi_return" | "AbiMember::pair")
        );
        assert_eq!(self.cxx_return_udt, self.name == "AbiMember::pair");
        assert_eq!(self.variadic, self.name == "abi_variadic");
        let convention = if self.name == "abi_vector" {
            VECTORCALL
        } else {
            0
        };
        assert_eq!(self.convention, convention, "{}", self.name);
        match self.name.as_str() {
            "abi_vector" => assert_eq!(self.args, [ValueType::Float(32); 6]),
            "abi_variadic" => assert_eq!(self.args, [ValueType::Integer(32)]),
            "abi_scalars" => assert_eq!(
                self.args,
                [
                    ValueType::Float(32),
                    ValueType::Float(64),
                    ValueType::Integer(32)
                ]
            ),
            "abi_packed" => assert_eq!(self.args, [ValueType::Vector128]),
            "abi_wide" => assert_eq!(
                self.args,
                [ValueType::Aggregate(128), ValueType::Integer(64)]
            ),
            _ => {}
        }
    }
}

fn value_type(
    types: &TypeFinder<'_>,
    aggregates: &BTreeMap<String, u64>,
    index: TypeIndex,
) -> ValueType {
    let record = types.find(index).unwrap().parse().unwrap();
    match record {
        TypeData::Primitive(value) if value.indirection.is_some() => ValueType::Integer(64),
        TypeData::Primitive(value) => match value.kind {
            PrimitiveKind::I32
            | PrimitiveKind::U32
            | PrimitiveKind::Long
            | PrimitiveKind::ULong => ValueType::Integer(32),
            PrimitiveKind::I64
            | PrimitiveKind::U64
            | PrimitiveKind::Quad
            | PrimitiveKind::UQuad => ValueType::Integer(64),
            PrimitiveKind::F32 => ValueType::Float(32),
            PrimitiveKind::F64 => ValueType::Float(64),
            other => panic!("unexpected fixture primitive {other:?}"),
        },
        TypeData::Pointer(_) => ValueType::Integer(64),
        TypeData::Modifier(value) => value_type(types, aggregates, value.underlying_type),
        TypeData::Class(value) => ValueType::Aggregate(
            u32::try_from(aggregates[value.name.to_string().as_ref()] * 8).unwrap(),
        ),
        TypeData::Union(value) if value.name.as_bytes() == b"__m128" => {
            assert_eq!(aggregates["__m128"], 16);
            ValueType::Vector128
        }
        other => panic!("unexpected fixture type {other:?}"),
    }
}

fn read_pdb(path: &Path, exports: &BTreeSet<u32>) -> BTreeMap<u32, Signature> {
    let mut pdb = pdb::PDB::open(File::open(path).unwrap()).unwrap();
    let information = pdb.type_information().unwrap();
    let mut types = information.finder();
    let mut records = information.iter();
    let mut aggregates = BTreeMap::new();
    while let Some(record) = records.next().unwrap() {
        types.update(&records);
        match record.parse() {
            Ok(TypeData::Class(value)) if !value.properties.forward_reference() => {
                aggregates.insert(value.name.to_string().into_owned(), value.size);
            }
            Ok(TypeData::Union(value)) if !value.properties.forward_reference() => {
                aggregates.insert(value.name.to_string().into_owned(), value.size);
            }
            _ => {}
        }
    }
    let ids = pdb.id_information().ok();
    let ids = ids.as_ref().map(|information| {
        let mut finder = information.finder();
        let mut records = information.iter();
        while records.next().unwrap().is_some() {
            finder.update(&records);
        }
        finder
    });
    let map = pdb.address_map().unwrap();
    let dbi = pdb.debug_information().unwrap();
    let mut modules = dbi.modules().unwrap();
    let mut signatures = BTreeMap::new();
    while let Some(module) = modules.next().unwrap() {
        let Some(module_info) = pdb.module_info(&module).unwrap() else {
            continue;
        };
        let mut symbols = module_info.symbols().unwrap();
        while let Some(symbol) = symbols.next().unwrap() {
            let raw_kind = symbol.raw_kind();
            if !matches!(raw_kind, 0x110f | 0x1110 | 0x1146 | 0x1147) {
                continue;
            }
            let pdb::SymbolData::Procedure(procedure) = symbol.parse().unwrap() else {
                unreachable!()
            };
            let Some(rva) = procedure
                .offset
                .to_rva(&map)
                .map(|rva| rva.0)
                .filter(|address| exports.contains(address))
            else {
                continue;
            };
            let mut index = procedure.type_index;
            if matches!(raw_kind, 0x1146 | 0x1147) || index.0 & 0x8000_0000 != 0 {
                let id = IdIndex(index.0 & 0x7fff_ffff);
                index = match ids.as_ref().unwrap().find(id).unwrap().parse().unwrap() {
                    IdData::Function(value) => value.function_type,
                    IdData::MemberFunction(value) => value.function_type,
                    other => panic!("procedure should reference a function ID: {other:?}"),
                };
            }
            let (result, attrs, count, args, has_this) =
                match types.find(index).unwrap().parse().unwrap() {
                    TypeData::Procedure(value) => (
                        value.return_type.unwrap(),
                        value.attributes,
                        value.parameter_count,
                        value.argument_list,
                        false,
                    ),
                    TypeData::MemberFunction(value) => (
                        value.return_type,
                        value.attributes,
                        value.parameter_count,
                        value.argument_list,
                        value.this_pointer_type.is_some(),
                    ),
                    other => panic!("unexpected procedure type {other:?}"),
                };
            let TypeData::ArgumentList(mut arguments) = types.find(args).unwrap().parse().unwrap()
            else {
                panic!("missing procedure argument list")
            };
            let variadic = arguments.arguments.last() == Some(&NOTYPE);
            assert_eq!(
                usize::from(count),
                arguments.arguments.len(),
                "{}",
                procedure.name
            );
            if variadic {
                arguments.arguments.pop();
            }
            let result = value_type(&types, &aggregates, result);
            let signature = Signature {
                name: procedure.name.to_string().into_owned(),
                args: arguments
                    .arguments
                    .into_iter()
                    .map(|index| value_type(&types, &aggregates, index))
                    .collect(),
                convention: attrs.calling_convention(),
                has_this,
                has_sret: attrs.cxx_return_udt() || matches!(result, ValueType::Aggregate(65..)),
                cxx_return_udt: attrs.cxx_return_udt(),
                variadic,
            };
            assert!(signatures.insert(rva, signature).is_none());
        }
    }
    assert_eq!(
        signatures.keys().copied().collect::<BTreeSet<_>>(),
        *exports
    );
    signatures
}

type Observations = BTreeMap<Place, BTreeSet<u32>>;

fn callee_observations(frame: &Analysis) -> Observations {
    let mut found = Observations::new();
    for argument in &frame.arguments {
        for evidence in &argument.uses {
            if evidence.incoming == IncomingBits::All {
                found
                    .entry(Place::Gpr(argument.position))
                    .or_default()
                    .insert(evidence.part.width().bits());
            }
        }
    }
    for argument in &frame.scalar_arguments {
        if argument.incoming == IncomingBits::All {
            found
                .entry(Place::Xmm(argument.position))
                .or_default()
                .insert(argument.width.width().bits());
        }
    }
    for slot in &frame.stack_slots {
        if let StackRegion::IncomingArgument { position } = slot.region
            && let Ok(position) = u8::try_from(position)
            && slot
                .accesses
                .iter()
                .any(|access| matches!(access.kind, AccessKind::Read | AccessKind::ReadWrite))
        {
            let widths = found.entry(Place::Stack(position)).or_default();
            widths.extend(slot.width.map(|width| width.bits()));
            widths.extend(slot.byte_width.map(|bytes| u32::from(bytes) * 8));
        }
    }
    found
}

fn caller_observations(site: &CallSite, found: &mut Observations) {
    for argument in &site.arguments {
        found
            .entry(Place::Gpr(argument.position))
            .or_default()
            .insert(argument.register.part.width().bits());
    }
    for argument in &site.scalar_arguments {
        found
            .entry(Place::Xmm(argument.position))
            .or_default()
            .insert(argument.width.width().bits());
    }
    for argument in &site.stack_arguments {
        found
            .entry(Place::Stack(u8::try_from(argument.position).unwrap()))
            .or_default()
            .insert(argument.width.bits());
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Score {
    declared: usize,
    locations: usize,
    widths: usize,
    extras: usize,
    exact_counts: usize,
}

impl Score {
    fn add(
        &mut self,
        truth: &BTreeMap<Place, u32>,
        found: &Observations,
        variadic: bool,
    ) -> (usize, usize) {
        let locations = truth
            .keys()
            .filter(|place| found.contains_key(place))
            .count();
        let widths = truth
            .iter()
            .filter(|(place, bits)| found.get(place).is_some_and(|set| set.contains(bits)))
            .count();
        self.declared += truth.len();
        self.locations += locations;
        self.widths += widths;
        // A variadic argument list describes fixed parameters. Additional
        // machine locations past the last fixed position are outside this score.
        let last = truth
            .keys()
            .map(|place| place.position())
            .max()
            .unwrap_or(0);
        let found_count = found
            .keys()
            .filter(|place| !variadic || place.position() <= last)
            .count();
        self.extras += found_count - locations;
        self.exact_counts += usize::from(truth.len() == found_count);
        (locations, widths)
    }

    fn assert_baseline(self, baseline: Self, label: &str) {
        assert_eq!(
            self.declared, baseline.declared,
            "{label}: fixture coverage changed"
        );
        assert!(
            self.locations >= baseline.locations
                && self.widths >= baseline.widths
                && self.extras <= baseline.extras
                && self.exact_counts >= baseline.exact_counts,
            "{label}: {self:?} regressed from {baseline:?}"
        );
    }
}

#[test]
#[ignore = "requires the x64 MSVC compiler and linker with PDB output"]
fn current_win64_frame_and_calls_are_scored_against_pdb() {
    let Some(compiler) = corpus::require_found("x64 MSVC cl.exe", msvc::msvc_x64_cl()) else {
        return;
    };
    let scratch = msvc::new_scratch();
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    for optimization in ["/Od", "/O2"] {
        let directory = scratch.path().join(&optimization[1..]);
        fs::create_dir(&directory).unwrap();
        let mut callee = Score::default();
        let mut caller = Score::default();
        for (name, export_count) in [("abi_signatures.c", 18), ("abi_signatures.cpp", 3)] {
            let output = directory.join(if name.ends_with(".cpp") { "cpp" } else { "c" });
            fs::create_dir(&output).unwrap();
            let Some(dll) = corpus::require_found(
                "x64 MSVC link.exe",
                msvc::build_fixture(
                    &compiler,
                    &fixtures.join(name),
                    &output,
                    optimization,
                    true,
                    &[],
                    &[],
                ),
            ) else {
                return;
            };
            let snapshot = AnalysisSnapshot::from_bytes(fs::read(&dll).unwrap());
            let exports: BTreeSet<_> = snapshot
                .function_catalog
                .candidates
                .iter()
                .filter(|candidate| candidate.sources.contains(&FunctionSource::Export))
                .map(|candidate| candidate.rva)
                .collect();
            assert_eq!(exports.len(), export_count, "{optimization} {name}");
            let signatures = read_pdb(&dll.with_extension("pdb"), &exports);
            let frames: BTreeMap<_, _> = exports
                .iter()
                .map(|&rva| {
                    let analysis = snapshot.analyze_ir(u64::from(rva), 350).unwrap();
                    (rva, analysis.frame)
                })
                .collect();
            let mut called = BTreeSet::new();
            for &rva in &exports {
                let view = snapshot.disassemble_function(u64::from(rva), 350).unwrap();
                called.extend(
                    view.instructions
                        .iter()
                        .filter(|instruction| instruction.is_direct_near_call)
                        .filter_map(|instruction| {
                            instruction
                                .target?
                                .checked_sub(snapshot.pe.image_base)?
                                .try_into()
                                .ok()
                        })
                        .filter(|target| exports.contains(target)),
                );
            }
            let mut inbound: BTreeMap<u32, Observations> = BTreeMap::new();
            for frame in frames.values() {
                for site in &frame.call_sites {
                    caller_observations(site, inbound.entry(site.target_rva).or_default());
                }
            }
            for (rva, signature) in signatures {
                signature.check_fixture();
                let truth = signature.locations();
                let local = callee_observations(&frames[&rva]);
                let (local_locs, local_widths) = callee.add(&truth, &local, signature.variadic);
                let remote = called.contains(&rva).then(|| {
                    caller.add(
                        &truth,
                        inbound.get(&rva).unwrap_or(&Observations::new()),
                        signature.variadic,
                    )
                });
                eprintln!(
                    "{optimization} {:<25} declared {:>2} callee {local_locs}/{local_widths} callers {remote:?} cc={:#x} this={} sret={} cxx_udt={} varargs={}",
                    signature.name,
                    truth.len(),
                    signature.convention,
                    signature.has_this,
                    signature.has_sret,
                    signature.cxx_return_udt,
                    signature.variadic
                );
            }
        }
        eprintln!("{optimization} callee {callee:?}; caller {caller:?}");
        // Captured using MSVC 14.44.35207 on these fixtures.
        let (callee_baseline, caller_baseline) = if optimization == "/Od" {
            (
                Score {
                    declared: 68,
                    locations: 66,
                    widths: 66,
                    extras: 2,
                    exact_counts: 21,
                },
                Score {
                    declared: 62,
                    locations: 42,
                    widths: 42,
                    extras: 0,
                    exact_counts: 11,
                },
            )
        } else {
            (
                Score {
                    declared: 68,
                    locations: 65,
                    widths: 51,
                    extras: 0,
                    exact_counts: 19,
                },
                Score {
                    declared: 62,
                    locations: 59,
                    widths: 45,
                    extras: 0,
                    exact_counts: 16,
                },
            )
        };
        callee.assert_baseline(callee_baseline, &format!("{optimization} callee"));
        caller.assert_baseline(caller_baseline, &format!("{optimization} caller"));
    }
}
