//! Static payload producers: protection profiles, carving, bounded decoding,
//! bundle and installer listings, PE rebuild from captures, and the artifact
//! lineage graph that links every derived artifact to its parents (suite plan
//! T01). Nothing here executes the sample or modifies it.
//!
//! Submodules land one file at a time. Each is platform-neutral, uses checked
//! slicing and no `unsafe`, stays within published budgets, and reports a
//! completeness with named diagnostics instead of panicking on hostile input.
