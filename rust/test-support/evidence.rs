/// Compare the same flag definition from a standalone statement or a lazy
/// operand. An embedded definition gets a line of its own in both renderers.
pub fn comparison_effect(line: &str) -> Option<String> {
    let definition = line
        .trim()
        .strip_prefix("&& (")
        .or_else(|| line.trim().strip_prefix("|| ("))?
        .strip_suffix(',')?;
    definition
        .starts_with("flags = ")
        .then(|| format!("{definition};"))
}

pub fn is_comparison_definition(line: &str) -> bool {
    line.trim().starts_with("flags = cmp")
        || comparison_effect(line).is_some_and(|effect| effect.starts_with("flags = cmp"))
}
