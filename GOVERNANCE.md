# Aletheia governance

The project owner, [@zaehuncho](https://github.com/zaehuncho), is the lead
maintainer. The lead coordinates reviews, release decisions, and maintainer
appointments. When the project reaches three maintainers, they form a council
and record project decisions in the relevant issue or RFC.

## Review

Contributors follow the [contributor guide](CONTRIBUTING.md) and
[code of conduct](CODE_OF_CONDUCT.md). Once a second maintainer joins, the
project assigns review areas in `CODEOWNERS`. Parser, containment, `.github/`,
and release-tool changes require two approvals from that point onward.

Use `rfcs/NNNN-*.md` for changes to a schema major version, the plugin ABI,
the public API, or the responsible-use policy. Keep the RFC open for comments
for at least seven days. Record the decision and rationale in the RFC.

## Releases

The target cadence is a 0.x minor release every six weeks, with patches as
needed. Publish security releases out of band. The latest minor is the support
line during 0.x. After 1.0, a designated LTS minor receives 12 months of support.
The release checker enforces a shared version across the native workspace,
desktop package, and Python bindings.

The project plans three satellite repositories for separately maintained data.

| Repository | Scope |
| --- | --- |
| `aletheia-registry` | Plugin and pack registry |
| `aletheia-signatures` | Cited library and signature catalogs |
| `aletheia-corpus` | Known-source corpus recipes and ground truth |
