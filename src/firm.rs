//! Which call edges a resolver backs (decision #1168), in one place.
//!
//! The base writes each `CALLS` edge with the strategy that bound it. Resolver-backed: the
//! language servers' strategies (`lsp_*`), an import's binding (`import_map`), and the typed
//! resolvers of C#, PHP, Perl and Ruby (`cs_method_typed`, `php_static_resolved`, …), except their
//! fallbacks (`*_fallback`, `*_unindexed`, `*_unresolved`, `*_dynamic*`, `*_external*`). Everything
//! else (`unique_name`, `suffix_match`, `same_module`, `field_type_hint`, …) matched a name and is a
//! lead. A Groovy call on a parameter whose type its function declares (`param_type`) is bound by
//! that type, so it is backed too, as is a Groovy call on a field its class declares with a type (`field_type`), and a bare call (`m()`, `this.m()`) to a method of the caller's own class in a language with an implicit `this` (`same_class`: the class binds it), and a bare Zig call to a declaration of a container enclosing the caller (`lexical_scope`), and a Groovy call at the end of a receiver chain typed step by step from declared types (`type_chain`). Before 11 December 2026 only `lsp_*` and `import_map` counted, so every C# call the C#
//! resolver bound by type was shown as a guess (#1185 r11: polly's `AddChaosBehavior`, bound by
//! `cs_extension_method`, answered "nothing reaches it").

const TYPED: &[&str] = &["cs_", "php_", "perl_", "ruby_"];
const NOT_TYPED: &[&str] = &["fallback", "unindexed", "unresolved", "dynamic", "external"];

/// True when an edge bound by `strategy` is resolver-backed.
pub fn strategy(s: &str) -> bool {
    s.starts_with("lsp_") || s == "import_map" || s == "param_type" || s == "field_type" || s == "same_class" || s == "lexical_scope" || s == "type_chain" || (TYPED.iter().any(|p| s.starts_with(p)) && !NOT_TYPED.iter().any(|w| s.contains(w)))
}

/// True when an edge's JSON properties name a resolver-backed strategy.
pub fn properties(props: &str) -> bool {
    let key = "\"strategy\":\"";
    props.find(key).map(|i| &props[i + key.len()..]).and_then(|rest| rest.split('"').next()).is_some_and(strategy)
}

/// The same rule as an SQL expression (1 or 0) over a properties column, such as `e.properties`.
pub fn sql(props: &str) -> String {
    let s = format!("coalesce(json_extract({props},'$.strategy'),'')");
    let typed = TYPED.iter().map(|p| format!("substr({s},1,{}) = '{p}'", p.len())).collect::<Vec<_>>().join(" or ");
    let not = NOT_TYPED.iter().map(|w| format!("instr({s},'{w}') = 0")).collect::<Vec<_>>().join(" and ");
    format!("(case when substr({s},1,4) = 'lsp_' or {s} = 'import_map' or {s} = 'param_type' or {s} = 'field_type' or {s} = 'same_class' or {s} = 'lexical_scope' or {s} = 'type_chain' then 1 when ({typed}) and {not} then 1 else 0 end)")
}
