//! Metadata stored in a Python 3.12 marshal code object.

use super::marshal::ObjectId;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CodeObject {
    pub argument_count: u32,
    pub positional_only_count: u32,
    pub keyword_only_count: u32,
    pub stack_size: u32,
    pub flags: u32,
    pub bytecode: ObjectId,
    pub constants: ObjectId,
    pub names: ObjectId,
    pub locals_plus_names: ObjectId,
    pub locals_plus_kinds: ObjectId,
    pub filename: ObjectId,
    pub name: ObjectId,
    pub qualified_name: ObjectId,
    pub first_line: i32,
    pub line_table: ObjectId,
    pub exception_table: ObjectId,
}
