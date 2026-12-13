/*
 * lsp_resolve.h — Shared LSP-override resolver for the call-edge pipeline.
 *
 * Both pipeline paths (sequential cbm_pipeline_pass_calls and parallel
 * cbm_parallel_extract → resolve_file_calls) need to look up an
 * LSP-resolved call for a given (caller, callee) pair before falling back
 * to the registry's name-based resolver. Before this header existed, each
 * pipeline carried its own copy of that lookup with divergent confidence
 * floors and slightly different match semantics — most production
 * indexing went through the parallel path with a 0.5 floor while the
 * sequential path used 0.6, so the same project produced different
 * CALLS-edge attributions depending on which pipeline mode kicked in.
 *
 * Centralising the lookup here means both pipelines admit exactly the
 * same set of LSP overrides. Each pipeline still owns its own edge
 * emission (sequential uses emit_classified_edge, parallel uses
 * emit_service_edge) — this header only does the matching.
 *
 * Inline-only: no .c file needed.
 */
#ifndef CBM_PIPELINE_LSP_RESOLVE_H
#define CBM_PIPELINE_LSP_RESOLVE_H

#include "cbm.h"
#include "callable_sig.h"        /* cbm_qn_callable_base_len — leaf splitters skip the suffix */
#include "foundation/mem_core.h" /* field-owner index storage */
#include "graph_buffer/graph_buffer.h"
#include "foundation/constants.h"
#include "pipeline/pipeline.h" /* cbm_registry_unique_field_qn, cbm_resolution_t */
#include "service_patterns.h"  /* cbm_service_pattern_match for cbm_pipeline_service_name */

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdatomic.h>
#include <string.h>

/* Confidence floor below which LSP-resolved calls are ignored and the
 * registry resolver is consulted instead. Locked at 0.6 per the v1
 * Python-LSP integration plan; revisit when telemetry justifies a knob.
 * Applies to every language whose LSP populates result->resolved_calls
 * (Go, C/C++, Python, PHP). */
#define CBM_LSP_CONFIDENCE_FLOOR 0.6f

#if defined(CBM_CALL_REFERENCE_LOOKUP_TEST_API) && CBM_CALL_REFERENCE_LOOKUP_TEST_API
/* Test-build-only operation counter implemented by pass_usages.c. Keeping the
 * increment behind this seam lets the regression measure the real sequential
 * and fused-parallel materialization helper without retaining instrumentation
 * in production builds. */
void cbm_pipeline_lsp_reference_lookup_test_note_row(void);
#else
static inline void cbm_pipeline_lsp_reference_lookup_test_note_row(void) {}
#endif

/* Bare last segment of a (possibly qualified) name, splitting on the LAST
 * member/scope separator. C++ textual callees carry `::` (Class::method,
 * Ns::f) and `->` (p->run), while the LSP records dotted internal QNs
 * (Class.method). Splitting only on '.' (strrchr) leaves `Math::square`
 * and `p->run` intact, so they never match the LSP's `square`/`run` short
 * name and the type-aware strategy is silently dropped to the textual
 * registry. Treat '.', ':' and '>' as terminal separators so the bare
 * method name is recovered on BOTH the QN side (dotted, occasionally `::`
 * for template/alias scopes) and the textual side (`.`/`::`/`->`). Other
 * languages' callee names contain none of `::`/`->`, so this is a no-op
 * for them. */
static inline const char *cbm_lsp_bare_segment(const char *name) {
    if (!name) {
        return name;
    }
    const char *seg = name;
    /* Scan the base only: a callable identity suffix (#2061) belongs to the
     * leaf and may itself contain ':' (Swift labels) or '>' (generics). */
    const char *end = name + cbm_qn_callable_base_len(name);
    for (const char *p = name; p < end; p++) {
        /* '.' (dotted QN / Java-style member) and ':' (C++ `::`, last colon
         * wins) are member/scope separators. '>' is only a separator when it
         * closes the `->` arrow (preceded by '-'); a bare '>' closes a template
         * argument list ("identity<int>") and must NOT split, else the segment
         * would be the empty string after the trailing '>'. */
        if (*p == '.' || *p == ':' || (*p == '>' && p != name && p[-1] == '-')) {
            seg = p + SKIP_ONE;
        }
    }
    while (*seg && isspace((unsigned char)*seg)) {
        seg++;
    }
    return seg;
}

/* Tail helper: return the start of the final two dot-separated segments
 * ("Class.method") or NULL when the QN is too short. */
static inline const char *cbm_pipeline_qn_class_method_tail(const char *qn) {
    if (!qn) {
        return NULL;
    }
    /* The last '.' of the BASE QN: a callable identity suffix (#2061) never
     * contains '.', so this is the historical strrchr for every QN. */
    const char *last = NULL;
    size_t base_len = cbm_qn_callable_base_len(qn);
    for (size_t i = 0; i < base_len; i++) {
        if (qn[i] == '.') {
            last = qn + i;
        }
    }
    if (!last || last == qn) {
        return NULL;
    }
    const char *second = last;
    while (second > qn) {
        second--;
        if (*second == '.') {
            if (second == qn) {
                return qn;
            }
            return second + 1;
        }
    }
    return qn;
}

static inline const char *cbm_pipeline_call_callee_leaf(const char *callee_name) {
    return cbm_lsp_bare_segment(callee_name);
}

/* Gate for the unique-`Class.method`-tail fallbacks below. Tail-matching by
 * leaf is safe where class-per-file package semantics hold — the JVM
 * languages (Java/Kotlin): the declared `package` is ground truth, a class
 * name is unique within a package, and mixed Gradle/Maven source roots
 * (`src/main/java` + `src/main/kotlin`) legitimately produce path-derived
 * module QNs that disagree with the package-shaped QNs the LSP emits, so
 * the tail is the only reliable join key. In other languages the same-name
 * guarantee does not exist (Python/TS re-export shims, Go internal clones,
 * C++ template instantiations), and a single wrong-module coincidence
 * would fabricate a CALLS edge — so the fallbacks stay off there. */
static inline bool cbm_pipeline_lsp_allow_tail_match(CBMLanguage lang) {
    return lang == CBM_LANG_JAVA || lang == CBM_LANG_KOTLIN;
}

/* When a JVM callable-reference occurrence has no exact semantic target, its
 * ordinary-USAGE fallback must still respect package/import reachability.
 * `unique_name` and `suffix_match` are project-wide guesses: admitting either
 * would bind an unresolved `::handler` in one package to an unrelated callable
 * in another. Other languages retain their legacy value-usage fallback. */
static inline bool cbm_pipeline_call_reference_usage_fallback_allowed(CBMLanguage lang,
                                                                      const char *strategy) {
    if (lang != CBM_LANG_JAVA && lang != CBM_LANG_KOTLIN) {
        return true;
    }
    if (!strategy || !strategy[0]) {
        return false;
    }
    return strcmp(strategy, "unique_name") != 0 && strcmp(strategy, "suffix_match") != 0;
}

static inline bool cbm_pipeline_reference_candidate_fallback_allowed(
    CBMLanguage lang, const CBMUsage *usage, const char *strategy, const char *const *import_names,
    int import_count) {
    if (!usage) {
        return false;
    }
    bool reference_candidate =
        usage->kind == CBM_USAGE_CALL_REFERENCE ||
        (lang == CBM_LANG_KOTLIN && usage->kind == CBM_USAGE_VALUE && usage->may_be_call_reference);
    if (!reference_candidate ||
        cbm_pipeline_call_reference_usage_fallback_allowed(lang, strategy)) {
        return true;
    }
    /* Kotlin's project import map currently names the imported module rather
     * than the member. A syntactically explicit, locally imported `::name`
     * may therefore resolve by unique name after LSP proves it is not a
     * callable. Admit that ordinary USAGE only when the import map confirms
     * the local spelling; an unimported same-name symbol remains unreachable. */
    if (lang == CBM_LANG_KOTLIN && usage->ref_name && import_names) {
        for (int i = 0; i < import_count; i++) {
            if (import_names[i] && strcmp(import_names[i], usage->ref_name) == 0) {
                return true;
            }
        }
    }
    return false;
}

/* Explicit reference syntax always participates in the semantic join. An
 * ordinary value participates only when extraction marked the narrow direct
 * argument shape in a language whose resolver can prove callable identity;
 * without an exact LSP record it remains USAGE. */
static inline bool cbm_pipeline_usage_semantic_reference_candidate(const CBMUsage *usage) {
    if (!usage) {
        return false;
    }
    return usage->kind == CBM_USAGE_CALL_REFERENCE ||
           (usage->kind == CBM_USAGE_VALUE && usage->may_be_call_reference);
}

/* Lexical extraction has whole-scope information that a source-order semantic
 * walk can lack. In Python and JS/TS, a later local binding makes an earlier
 * same-named value local too; an LSP row that still points at the module
 * function must not override that proof. A callable-alias row is different:
 * it explicitly resolves the local binding itself to its assigned callable. */
static inline bool cbm_pipeline_usage_allows_semantic_reference(const CBMUsage *usage,
                                                                const CBMResolvedCall *resolved) {
    if (!usage || !resolved) {
        return false;
    }
    if (usage->kind != CBM_USAGE_VALUE || !usage->semantic_reference_blocked ||
        !usage->semantic_reference_local_shadow) {
        return true;
    }
    return resolved->strategy && strcmp(resolved->strategy, "lsp_callable_alias") == 0;
}

/* A blocked module value can still retain an ordinary edge to a same-named
 * non-callable declaration, but it must never fall back to an executable
 * declaration. A local lexical shadow rejects every raw-name fallback because
 * even a same-named module variable is a different binding. Exact semantic
 * rows are joined before either rule. This label check keeps sequential and
 * fused resolution aligned. */
static inline bool cbm_pipeline_node_is_callable_target(const cbm_gbuf_node_t *node) {
    if (!node || !node->label) {
        return false;
    }
    return strcmp(node->label, "Function") == 0 || strcmp(node->label, "Method") == 0 ||
           strcmp(node->label, "Constructor") == 0 || strcmp(node->label, "Class") == 0;
}

/* An ES module's scope: a bare name the file never binds (no declaration,
 * parameter, local or import: CBMCall.callee_unbound_in_file) is a global
 * (`describe`, `test`, `expect` of vitest), never another module's export, so
 * a project-wide name guess (unique_name, suffix_match, fuzzy) for it is
 * dropped in a JS/TS file that imports something. A file with no import may
 * be a script that uses project globals, and is left as it was. same_module,
 * import_map and engine rows are untouched. Both resolvers call this:
 * pass_calls.c and pass_parallel.c. */
static inline bool cbm_es_suppress_unscoped_bare_guess(CBMLanguage lang, bool is_method,
                                                       bool unbound, const char *callee,
                                                       const char *strategy, int import_count) {
    if (!(lang == CBM_LANG_JAVASCRIPT || lang == CBM_LANG_TYPESCRIPT || lang == CBM_LANG_TSX) ||
        is_method || !unbound || !callee || !strategy || import_count <= 0 ||
        strchr(callee, '.')) {
        return false;
    }
    return strcmp(strategy, "unique_name") == 0 || strcmp(strategy, "suffix_match") == 0 ||
           strcmp(strategy, "fuzzy") == 0;
}

/* A Groovy method pointer (`this.&name`, `Type.&name`) is explicit callable
 * syntax in a language with no resolver: its name-guessed callable target is
 * kept as CALL_REFERENCE, and the edge names the guess's strategy. */
static inline bool cbm_pipeline_groovy_method_pointer(CBMLanguage lang, const CBMUsage *usage,
                                                      const cbm_gbuf_node_t *tgt) {
    return lang == CBM_LANG_GROOVY && usage && usage->kind == CBM_USAGE_CALL_REFERENCE &&
           cbm_pipeline_node_is_callable_target(tgt);
}

/* The parent_class value of a node's properties, and its length (0 when none). */
static inline size_t cbm_pipeline_parent_class(const char *props, const char **out) {
    static const char key[] = "\"parent_class\":\"";
    const char *p = props ? strstr(props, key) : NULL;
    if (!p) {
        return 0;
    }
    p += sizeof(key) - 1;
    const char *e = strchr(p, '"');
    *out = p;
    return e ? (size_t)(e - p) : 0;
}

/* A bare call (`m()`, `this.m()`) in a language whose method bodies call their
 * own class's methods without a receiver, bound by name to a Method of the
 * caller's own class: the class binds it, not the name, and the edge says so
 * with strategy `same_class`. Only name strategies are replaced. A call bound to
 * a Variable or Field of the class (`inner[0]`) or to a method of another class
 * (an inherited one the guess placed in a subclass) keeps its guess. MUST be
 * applied in pass_calls.c and pass_parallel.c alike. */
static inline bool cbm_pipeline_same_class_call(CBMLanguage lang, const char *callee,
                                                const char *strategy,
                                                const cbm_gbuf_node_t *src,
                                                const cbm_gbuf_node_t *tgt) {
    if (!(lang == CBM_LANG_GROOVY || lang == CBM_LANG_JAVA || lang == CBM_LANG_KOTLIN ||
          lang == CBM_LANG_SCALA || lang == CBM_LANG_DART || lang == CBM_LANG_CRYSTAL) ||
        !callee || !strategy || !src || !tgt || !tgt->label || strcmp(tgt->label, "Method") != 0) {
        return false;
    }
    if (strcmp(strategy, "unique_name") != 0 && strcmp(strategy, "suffix_match") != 0 &&
        strcmp(strategy, "same_module") != 0 && strcmp(strategy, "import_scope") != 0) {
        return false;
    }
    const char *bare = strncmp(callee, "this.", 5) == 0 ? callee + 5 : callee;
    if (strchr(bare, '.')) {
        return false;
    }
    const char *a = NULL;
    const char *b = NULL;
    size_t al = cbm_pipeline_parent_class(src->properties_json, &a);
    size_t bl = cbm_pipeline_parent_class(tgt->properties_json, &b);
    return al > 0 && al == bl && strncmp(a, b, al) == 0;
}

/* A bare call (`m()`, `this.m()`) in a language whose method bodies call their
 * own class's methods without a receiver, guessed by name onto a method of
 * another class while the caller's own class declares a method of that name:
 * the own class's binds it (nextflow: once 93 more Groovy files parsed,
 * TaskPollingMonitor's `submit(handler)` went to GridTaskHandler.submit, one
 * of 21 by that name). Returns that method's node, the first of its
 * overloads, or NULL. Only name strategies are replaced. MUST be applied in
 * pass_calls.c and pass_parallel.c alike, before cbm_pipeline_same_class_call. */
static inline const cbm_gbuf_node_t *cbm_pipeline_own_class_method(
    CBMLanguage lang, const cbm_registry_t *reg, const cbm_gbuf_t *gb, const char *callee,
    const char *strategy, const cbm_gbuf_node_t *src, const cbm_gbuf_node_t *tgt) {
    if (!(lang == CBM_LANG_GROOVY || lang == CBM_LANG_JAVA || lang == CBM_LANG_KOTLIN ||
          lang == CBM_LANG_SCALA || lang == CBM_LANG_DART || lang == CBM_LANG_CRYSTAL) ||
        !reg || !gb || !callee || !strategy || !src || !tgt) {
        return NULL;
    }
    if (strcmp(strategy, "unique_name") != 0 && strcmp(strategy, "suffix_match") != 0 &&
        strcmp(strategy, "same_module") != 0 && strcmp(strategy, "import_scope") != 0) {
        return NULL;
    }
    const char *bare = strncmp(callee, "this.", 5) == 0 ? callee + 5 : callee;
    if (!bare[0] || strchr(bare, '.')) {
        return NULL;
    }
    const char *a = NULL;
    const char *b = NULL;
    size_t al = cbm_pipeline_parent_class(src->properties_json, &a);
    size_t bl = cbm_pipeline_parent_class(tgt->properties_json, &b);
    if (al == 0 || (al == bl && strncmp(a, b, al) == 0)) {
        return NULL; /* no class, or the guess is already the own class's */
    }
    const char *own = a + al;
    while (own > a && own[-1] != '.') {
        own--;
    }
    if ((size_t)(a + al - own) == strlen(bare) && strncmp(own, bare, strlen(bare)) == 0) {
        return NULL; /* `SizedCollection(...)` in its own class: a constructor call, not a method */
    }
    const char **cands = NULL;
    int n = 0;
    cbm_registry_find_by_name(reg, bare, &cands, &n);
    for (int i = 0; i < n; i++) {
        const cbm_gbuf_node_t *c = cbm_gbuf_find_by_qn(gb, cands[i]);
        const char *p = NULL;
        size_t pl = c ? cbm_pipeline_parent_class(c->properties_json, &p) : 0;
        if (c && c->label && strcmp(c->label, "Method") == 0 && pl == al &&
            strncmp(p, a, al) == 0 && c->id != src->id) {
            return c;
        }
    }
    return NULL;
}

/* Rust: a call in a macro's tokens whose receiver is a literal or a call
 * result the text cannot name (`"a".to_string(`, `(..).unwrap(`, as
 * extract_calls.c rust_macro_token_calls writes them) has no receiver a name
 * could stand for: no name strategy may bind it (cargo: `.unwrap()` on
 * `get::<T>(k)` bound to a project `fn unwrap`). A resolver-backed edge for
 * it is kept. MUST be applied in pass_calls.c and pass_parallel.c alike. */
static inline bool cbm_rust_suppress_opaque_receiver_guess(CBMLanguage lang, const char *callee,
                                                           const char *strategy,
                                                           const cbm_gbuf_t *gb,
                                                           const cbm_gbuf_node_t *tgt) {
    if (lang != CBM_LANG_RUST || !callee || !strategy || strncmp(strategy, "lsp", 3) == 0) {
        return false;
    }
    if (strncmp(callee, "(..).", 5) == 0) {
        return true;
    }
    const char *p = callee;
    if (*p == 'b' || *p == 'r') {
        p++;
    }
    if (!(*p == '"' || *p == '\'' || (*p >= '0' && *p <= '9'))) {
        return false;
    }
    /* A literal's type is std's, but a project trait may be implemented for
     * it (cargo: `impl IntoUrl for &str`, `"https://..".into_url()`): a
     * method of a project trait stays a guess; any other target is dropped. */
    const cbm_gbuf_edge_t **in = NULL;
    int n = 0;
    if (gb && tgt) {
        cbm_gbuf_find_edges_by_target_type(gb, tgt->id, "DEFINES_METHOD", &in, &n);
    }
    for (int i = 0; i < n; i++) {
        const cbm_gbuf_node_t *owner = cbm_gbuf_find_by_id(gb, in[i]->source_id);
        if (owner && owner->label && strcmp(owner->label, "Interface") == 0) {
            return false;
        }
    }
    return true;
}

/* Rust: a bare `Some(..)`, `Ok(..)` or `Err(..)` is the prelude's enum
 * variant. A module's own items shadow the prelude, so a same-module
 * definition of that name may be it; a definition elsewhere is reached only
 * through an import, which a name guess is not (serde: 8 `Some(x)` calls
 * bound by unique_name to a test file's `struct Some;`). Name strategies
 * other than same_module are dropped. MUST be applied in pass_calls.c and
 * pass_parallel.c alike. */
static inline bool cbm_rust_suppress_prelude_variant(CBMLanguage lang, const char *callee,
                                                     const char *strategy) {
    if (lang != CBM_LANG_RUST || !callee || !strategy) {
        return false;
    }
    if (strcmp(strategy, "unique_name") != 0 && strcmp(strategy, "suffix_match") != 0 &&
        strcmp(strategy, "fuzzy") != 0 && strcmp(strategy, "field_type_hint") != 0 &&
        strcmp(strategy, "qualified_suffix") != 0) {
        return false;
    }
    return strcmp(callee, "Some") == 0 || strcmp(callee, "Ok") == 0 || strcmp(callee, "Err") == 0;
}

/* Rust: a method call `x.m(...)` (receiver syntax: the callee's last `::`
 * segment holds a `.`) can only reach a fn that takes `self`. A name guess
 * onto a free Function, or onto a Method whose signature has no `self`
 * receiver (an associated fn: `MatchesError::unwrap(id, r)`,
 * `Deserialize::deserialize(deserializer)`), is fabricated (cargo: 984
 * `x.unwrap()` calls bound to mdman's `fn unwrap(text, front, back)`). Only
 * name strategies are dropped. MUST be applied in pass_calls.c and
 * pass_parallel.c alike. */
static inline bool cbm_rust_suppress_method_call_to_free_fn(CBMLanguage lang, const char *callee,
                                                            const char *strategy,
                                                            const cbm_gbuf_node_t *tgt) {
    if (lang != CBM_LANG_RUST || !callee || !strategy || !tgt || !tgt->label) {
        return false;
    }
    if (strcmp(strategy, "unique_name") != 0 && strcmp(strategy, "suffix_match") != 0 &&
        strcmp(strategy, "fuzzy") != 0 && strcmp(strategy, "field_type_hint") != 0 &&
        strcmp(strategy, "same_module") != 0) {
        return false;
    }
    const char *last = callee;
    for (const char *p = callee; p[0]; p++) {
        if (p[0] == ':' && p[1] == ':') {
            last = p + 2;
        }
    }
    if (!strchr(last, '.')) {
        return false; /* a path call `T::f(..)` may name an associated fn */
    }
    if (strcmp(tgt->label, "Function") == 0) {
        return true;
    }
    if (strcmp(tgt->label, "Method") != 0 || !tgt->properties_json) {
        return false;
    }
    const char *sig = strstr(tgt->properties_json, "\"signature\":\"");
    if (!sig) {
        return false; /* nothing to read: keep */
    }
    const char *p = sig + 13;
    if (*p != '(') {
        return false;
    }
    p++;
    for (;;) { /* spaces, and the JSON escapes \r \n \t of a line break */
        if (*p == ' ') {
            p++;
        } else if (p[0] == '\\' && (p[1] == 'n' || p[1] == 'r' || p[1] == 't')) {
            p += 2;
        } else {
            break;
        }
    }
    if (*p == '&') {
        p++;
        while (*p == ' ') {
            p++;
        }
        if (*p == '\'') { /* a lifetime */
            while (*p && *p != ' ') {
                p++;
            }
            while (*p == ' ') {
                p++;
            }
        }
    }
    if (strncmp(p, "mut ", 4) == 0) {
        p += 4;
    }
    bool takes_self = strncmp(p, "self", 4) == 0 &&
                      !(isalnum((unsigned char)p[4]) || p[4] == '_');
    return !takes_self;
}

/* A Rust method call the LSP typed and found no method for, on a receiver whose
 * type is a std one (`core.`, `alloc.`, `std.`: `self.files.iter()` on a
 * Vec, `self.name.as_ref()` on an Option), bound by name to a method of a
 * project struct or enum: that method is reached through its own type only,
 * so the guess is wrong (cargo: `.iter()` on Vec fields went to
 * BuildScriptOutputs.iter, `.as_ref()` on Option fields to Secret.as_ref).
 * The LSP's row at the call's exact site is the evidence. A project trait's
 * method (an extension trait on a std type) has no struct or enum parent and
 * is kept. A path call the file's `use` lines resolve into std
 * (`PathBuf::new`, `fs::write` with `use std::fs;`) names no project
 * function at all. MUST be applied in pass_calls.c and pass_parallel.c alike. */
static inline bool cbm_rust_suppress_std_receiver_guess(CBMLanguage lang, const CBMCall *call,
                                                        const char *strategy,
                                                        const cbm_gbuf_t *gb,
                                                        const cbm_gbuf_node_t *tgt,
                                                        const CBMResolvedCallArray *rows) {
    if (lang != CBM_LANG_RUST || !call || !call->enclosing_func_qn || !strategy || !gb || !tgt ||
        !tgt->label || !tgt->qualified_name || !rows) {
        return false;
    }
    if (strcmp(strategy, "unique_name") != 0 && strcmp(strategy, "suffix_match") != 0 &&
        strcmp(strategy, "fuzzy") != 0 && strcmp(strategy, "field_type_hint") != 0 &&
        strcmp(strategy, "same_module") != 0) {
        return false;
    }
    if (strcmp(tgt->label, "Field") == 0) {
        return true; /* a name never calls a struct field (`vec!` -> RcVecIter.vec) */
    }
    /* A bare name never calls a method: a Rust method call has a receiver
     * (`x.m()`) or a path (`T::m()`). The bare names guessed onto methods are
     * macros (`matches!(..)` -> FilterRule.matches) and free functions of
     * std (`drop(x)` -> CommandReader.drop). */
    if (strcmp(tgt->label, "Method") == 0 && call->callee_name &&
        !strpbrk(call->callee_name, ".:")) {
        return true;
    }
    if (call->site_end_byte <= call->site_start_byte) {
        return false; /* no exact site to match the LSP's row */
    }
    /* 1: a method on a std-typed receiver; 2: a path the use lines resolve
     * into std (`PathBuf::new`, `fs::write` with `use std::fs`). */
    int std_row = 0;
    for (int i = 0; i < rows->count && !std_row; i++) {
        const CBMResolvedCall *r = &rows->items[i];
        if (r->site_start_byte != call->site_start_byte ||
            r->site_end_byte != call->site_end_byte || !r->strategy || !r->reason ||
            !r->callee_qn || !r->caller_qn || strcmp(r->strategy, "lsp_unresolved") != 0 ||
            strcmp(r->caller_qn, call->enclosing_func_qn) != 0 ||
            !(strncmp(r->callee_qn, "core.", 5) == 0 || strncmp(r->callee_qn, "alloc.", 6) == 0 ||
              strncmp(r->callee_qn, "std.", 4) == 0)) {
            continue;
        }
        std_row = strcmp(r->reason, "method_not_found") == 0           ? 1
                  : strcmp(r->reason, "function_not_in_registry") == 0 ? 2
                                                                       : 0;
    }
    /* 3: the LSP resolved this very site by the receiver's type (a dispatch,
     * a prelude trait, a macro) to a target other than the guess: a derived
     * `Profile.clone` with no graph node, `vec!` (alloc.vec.vec), or a method
     * of a dependency's type (`git2.Repository.head`). */
    for (int i = 0; i < rows->count && !std_row; i++) {
        const CBMResolvedCall *r = &rows->items[i];
        if (r->site_start_byte != call->site_start_byte ||
            r->site_end_byte != call->site_end_byte || !r->strategy || !r->callee_qn ||
            !r->caller_qn || strcmp(r->caller_qn, call->enclosing_func_qn) != 0 ||
            strcmp(r->callee_qn, tgt->qualified_name) == 0) {
            continue;
        }
        static const char *const typed[] = {"lsp_method_dispatch", "lsp_trait_dispatch",
                                            "lsp_deref_dispatch",  "lsp_bound_dispatch",
                                            "lsp_prelude_trait",   "lsp_macro",
                                            NULL};
        for (const char *const *t = typed; *t && !std_row; t++) {
            std_row = strcmp(r->strategy, *t) == 0 ? 3 : 0;
        }
        if (std_row == 3) {
            /* the LSP's target is a std one, or a project QN (the guess's
             * project prefix): a path through a workspace crate's name
             * (`clap.Command`) proves nothing here */
            const char *q = r->callee_qn;
            const char *tq = tgt->qualified_name;
            const char *pd = strchr(tq, '.');
            size_t pl = pd ? (size_t)(pd - tq) : 0;
            bool ext = strncmp(q, "core.", 5) == 0 || strncmp(q, "alloc.", 6) == 0 ||
                       strncmp(q, "std.", 4) == 0;
            bool proj = pl > 0 && strncmp(q, tq, pl) == 0 && q[pl] == '.';
            if (proj && strcmp(r->strategy, "lsp_prelude_trait") == 0) {
                /* its `T.m` is spelled even when T is no project type: the
                 * type part must be a node (`Command` deriving Clone is) */
                const char *qd = strrchr(q, '.');
                char tbuf[CBM_SZ_512];
                size_t tl = qd ? (size_t)(qd - q) : 0;
                proj = tl > 0 && tl < sizeof(tbuf);
                if (proj) {
                    memcpy(tbuf, q, tl);
                    tbuf[tl] = '\0';
                    proj = cbm_gbuf_find_by_qn(gb, tbuf) != NULL;
                }
            }
            std_row = ext || proj ? 3 : 0;
        }
        if (!std_row && strcmp(r->strategy, "lsp_unresolved") == 0 && r->reason &&
            strcmp(r->reason, "method_not_found_dep") == 0) {
            std_row = 3; /* a declared dependency crate's type (rust_lsp.c) */
        }
    }
    if (std_row == 3) {
        /* Rows that disagree are no evidence when another row at the site
         * names the guess itself. */
        for (int i = 0; i < rows->count; i++) {
            const CBMResolvedCall *r = &rows->items[i];
            if (r->site_start_byte == call->site_start_byte &&
                r->site_end_byte == call->site_end_byte && r->callee_qn && r->strategy &&
                strcmp(r->callee_qn, tgt->qualified_name) == 0 &&
                (strcmp(r->strategy, "lsp_method_dispatch") == 0 ||
                 strcmp(r->strategy, "lsp_trait_dispatch") == 0 ||
                 strcmp(r->strategy, "lsp_deref_dispatch") == 0 ||
                 strcmp(r->strategy, "lsp_bound_dispatch") == 0 ||
                 strcmp(r->strategy, "lsp_direct") == 0)) {
                return false;
            }
        }
        return strcmp(tgt->label, "Function") == 0 || strcmp(tgt->label, "Method") == 0;
    }
    if (std_row == 2) {
        return strcmp(tgt->label, "Function") == 0 || strcmp(tgt->label, "Method") == 0;
    }
    /* 4: a path call `Type::m` whose type the LSP resolved and whose method it
     * did not find (derived, external, or std through a re-export:
     * `crate.workspace.Features.default`, `clap_complete.CompletionCandidate.new`,
     * `cargo_util.collections.HashMap.default`). The method is Type's, so a
     * guess onto a method of a type with another name (GlobalContext.default,
     * CliError.new) is wrong. A guess onto a `Type` of the same name, or onto
     * a trait's method, stays. */
    if (!std_row && strcmp(tgt->label, "Method") == 0 && call->callee_name &&
        strstr(call->callee_name, "::")) {
        const char *tdot = strrchr(tgt->qualified_name, '.');
        const char *towner = NULL;
        for (const char *q = tgt->qualified_name; tdot && q < tdot; q++) {
            if (*q == '.') {
                towner = q + 1;
            }
        }
        size_t tol = towner ? (size_t)(tdot - towner) : 0;
        for (int i = 0; i < rows->count && tol; i++) {
            const CBMResolvedCall *r = &rows->items[i];
            if (r->site_start_byte != call->site_start_byte ||
                r->site_end_byte != call->site_end_byte || !r->strategy || !r->reason ||
                !r->callee_qn || !r->caller_qn || strcmp(r->strategy, "lsp_unresolved") != 0 ||
                strcmp(r->reason, "function_not_in_registry") != 0 ||
                strcmp(r->caller_qn, call->enclosing_func_qn) != 0) {
                continue;
            }
            const char *mdot = strrchr(r->callee_qn, '.');
            const char *type = NULL;
            for (const char *q = r->callee_qn; mdot && q < mdot; q++) {
                if (*q == '.') {
                    type = q + 1;
                }
            }
            if (!type || !isupper((unsigned char)type[0])) {
                continue; /* `module::f`: no type named */
            }
            size_t tl = (size_t)(mdot - type);
            if (tl != tol || strncmp(type, towner, tl) != 0) {
                /* A trait's method stays: the type implements or derives it
                 * (`Cli::command` -> CommandFactory.command). */
                char owner_qn[CBM_SZ_512];
                size_t on = (size_t)(tdot - tgt->qualified_name);
                const cbm_gbuf_node_t *owner = NULL;
                if (on < sizeof(owner_qn)) {
                    memcpy(owner_qn, tgt->qualified_name, on);
                    owner_qn[on] = '\0';
                    owner = cbm_gbuf_find_by_qn(gb, owner_qn);
                }
                return !(owner && owner->label &&
                         (strcmp(owner->label, "Interface") == 0 ||
                          strcmp(owner->label, "Trait") == 0));
            }
        }
    }
    if (std_row != 1 || strcmp(tgt->label, "Method") != 0) {
        return false;
    }
    const char *dot = strrchr(tgt->qualified_name, '.');
    if (!dot || dot == tgt->qualified_name) {
        return false;
    }
    char parent[CBM_SZ_512];
    size_t n = (size_t)(dot - tgt->qualified_name);
    if (n >= sizeof(parent)) {
        return false;
    }
    memcpy(parent, tgt->qualified_name, n);
    parent[n] = '\0';
    const cbm_gbuf_node_t *owner = cbm_gbuf_find_by_qn(gb, parent);
    return owner && owner->label &&
           (strcmp(owner->label, "Struct") == 0 || strcmp(owner->label, "Enum") == 0);
}

/* Kotlin `X.m(...)` bound by name to a method of a final class or object Y
 * (CBM_PROP_KOTLIN_FINAL) named other than X: no type extends Y, so its members
 * are reached through Y alone, and the guess is wrong (exposed: `Region.new {}`,
 * an inherited EntityClass.new, went to a test class's companion `new`; 195 of
 * the 204 edges into it came through a type name). X is the receiver's last
 * segment, past a `.Companion`, and must be a capitalized identifier: a
 * lower-case receiver is a value whose type is unknown here, and a call or
 * other expression is not a type name. MUST be applied in pass_calls.c and
 * pass_parallel.c alike. */
static inline bool cbm_kotlin_suppress_other_final(CBMLanguage lang, const char *callee,
                                                   const char *strategy, const cbm_gbuf_t *gb,
                                                   const cbm_gbuf_node_t *tgt) {
    if (lang != CBM_LANG_KOTLIN || !callee || !strategy || !gb || !tgt || !tgt->label ||
        strcmp(tgt->label, "Method") != 0) {
        return false;
    }
    if (strcmp(strategy, "unique_name") != 0 && strcmp(strategy, "suffix_match") != 0) {
        return false;
    }
    const char *end = strrchr(callee, '.');
    if (!end) {
        return false;
    }
    static const char comp[] = ".Companion";
    size_t cl = sizeof(comp) - 1;
    if ((size_t)(end - callee) > cl && strncmp(end - cl, comp, cl) == 0) {
        end -= cl;
    }
    const char *recv = end;
    while (recv > callee && recv[-1] != '.') {
        recv--;
    }
    size_t rl = (size_t)(end - recv);
    if (rl == 0 || recv[0] < 'A' || recv[0] > 'Z') {
        return false;
    }
    for (size_t i = 0; i < rl; i++) {
        char ch = recv[i];
        if (!((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
              ch == '_')) {
            return false; /* an expression (`Case().When`, `f(a, B.C).m`), not a type name */
        }
    }
    const char *p = NULL;
    size_t pl = cbm_pipeline_parent_class(tgt->properties_json, &p);
    if (pl == 0 || pl >= CBM_SZ_512) {
        return false;
    }
    char owner_qn[CBM_SZ_512];
    memcpy(owner_qn, p, pl);
    owner_qn[pl] = '\0';
    const char *last = strrchr(owner_qn, '.');
    last = last ? last + 1 : owner_qn;
    if (strlen(last) == rl && strncmp(last, recv, rl) == 0) {
        return false;
    }
    const cbm_gbuf_node_t *owner = cbm_gbuf_find_by_qn(gb, owner_qn);
    return owner && owner->properties_json &&
           strstr(owner->properties_json, "\"" CBM_PROP_KOTLIN_FINAL "\":\"1\"") != NULL;
}

/* Zig resolves a bare name lexically: `foo()` names a declaration of a container
 * that encloses the call (the file is the outermost). A bare call bound by name to
 * a Function or Method whose container QN is a prefix of the caller's QN is bound by
 * that scope: strategy `lexical_scope`. Only name strategies are replaced. MUST be
 * applied in pass_calls.c and pass_parallel.c alike.
 *
 * JavaScript/TypeScript resolve a bare name the same way: `foo()` / `new Foo()`
 * bound by name to a Function, Class or Variable of the same file whose container
 * encloses the caller (or is the caller: top-level code is the Module) is that
 * declaration, unless a parameter, local or destructured name of an enclosing
 * function hides it (`locally_bound`, CBMCall.callee_is_locally_bound). */
static inline bool cbm_pipeline_zig_lexical_call(CBMLanguage lang, const char *callee,
                                                 const char *strategy,
                                                 const cbm_gbuf_node_t *src,
                                                 const cbm_gbuf_node_t *tgt,
                                                 bool locally_bound) {
    bool es = lang == CBM_LANG_JAVASCRIPT || lang == CBM_LANG_TYPESCRIPT || lang == CBM_LANG_TSX;
    if ((lang != CBM_LANG_ZIG && !es) || !callee || !strategy || !src || !tgt || !tgt->label ||
        !src->qualified_name || !tgt->qualified_name || strchr(callee, '.')) {
        return false;
    }
    if (es ? (locally_bound || !src->file_path || !tgt->file_path ||
              strcmp(src->file_path, tgt->file_path) != 0 ||
              (strcmp(tgt->label, "Function") != 0 && strcmp(tgt->label, "Class") != 0 &&
               strcmp(tgt->label, "Variable") != 0))
           : (strcmp(tgt->label, "Function") != 0 && strcmp(tgt->label, "Method") != 0)) {
        return false;
    }
    if (strcmp(strategy, "unique_name") != 0 && strcmp(strategy, "suffix_match") != 0 &&
        strcmp(strategy, "same_module") != 0) {
        return false;
    }
    const char *last = strrchr(tgt->qualified_name, '.');
    if (!last || (es && strcmp(last + 1, callee) != 0)) {
        return false;
    }
    size_t plen = (size_t)(last - tgt->qualified_name);
    return strncmp(src->qualified_name, tgt->qualified_name, plen) == 0 &&
           (src->qualified_name[plen] == '.' || (es && src->qualified_name[plen] == '\0'));
}

/* The Kotlin resolver claims a property READ on a typed receiver with an exact
 * row (lsp_kt_property_ref) so that the raw-name fallback cannot borrow a
 * same-named function. That row names a property, never a function value. Its
 * QN is not always materialized under that spelling (a property of a nested
 * class); the graph lookup then finds nothing, or its unique-callable step
 * picks a same-named function elsewhere (#1555: okhttp `server.webSocket` -> a
 * test function `webSocket`, a fabricated CALL_REFERENCE). Such a row is not
 * admissible: the caller falls back by name, restricted to non-callable
 * targets, which binds the property's own node as before the receiver was
 * typed and can never borrow a function. */
static inline bool cbm_pipeline_reference_target_admissible(const CBMResolvedCall *ref,
                                                            const cbm_gbuf_node_t *tgt) {
    if (!ref || !ref->strategy || strcmp(ref->strategy, "lsp_kt_property_ref") != 0) {
        return true;
    }
    return tgt && !cbm_pipeline_node_is_callable_target(tgt);
}

static inline int cbm_pipeline_qn_class_method_tail_eq(const char *qn, const char *tail) {
    const char *qt = cbm_pipeline_qn_class_method_tail(qn);
    return qt && tail && strcmp(qt, tail) == 0;
}

static inline const cbm_gbuf_node_t *cbm_pipeline_lsp_target_node_policy(
    const cbm_gbuf_t *gbuf, const char *project_name, const char *callee_qn, bool allow_tail_match,
    bool allow_unique_callable_fallback);

/* Local and cross passes may spell one exact invocation target with and without
 * the project prefix. Collapse that cross-language case only when exact graph
 * lookup maps both spellings to one materialized node. JVM passes additionally
 * reconcile file/project and declared-package QNs below; Class.method-tail
 * equality alone is insufficient because two packages can declare the same
 * class and method. */
static inline bool cbm_pipeline_invocation_targets_equal(const char *left_qn, const char *right_qn,
                                                         const cbm_gbuf_t *gbuf,
                                                         const char *project_name,
                                                         bool allow_tail_match) {
    if (!left_qn || !right_qn) {
        return false;
    }
    if (strcmp(left_qn, right_qn) == 0) {
        return true;
    }
    if (!gbuf || !project_name) {
        return false;
    }
    const cbm_gbuf_node_t *left_exact =
        cbm_pipeline_lsp_target_node_policy(gbuf, project_name, left_qn, false, false);
    const cbm_gbuf_node_t *right_exact =
        cbm_pipeline_lsp_target_node_policy(gbuf, project_name, right_qn, false, false);
    if (left_exact && right_exact) {
        return left_exact->id == right_exact->id;
    }
    if (!allow_tail_match) {
        return false;
    }
    const char *left_tail = cbm_pipeline_qn_class_method_tail(left_qn);
    const char *right_tail = cbm_pipeline_qn_class_method_tail(right_qn);
    if (!left_tail || !right_tail || strcmp(left_tail, right_tail) != 0) {
        return false;
    }
    /* Two package-shaped rows that both reach a node only through the tail
     * fallback are still distinct semantic claims. Require at least one row
     * to name the materialized node exactly (or by project-prefix retry). */
    if (!left_exact && !right_exact) {
        return false;
    }
    const cbm_gbuf_node_t *left =
        left_exact ? left_exact
                   : cbm_pipeline_lsp_target_node_policy(gbuf, project_name, left_qn, true, true);
    const cbm_gbuf_node_t *right =
        right_exact ? right_exact
                    : cbm_pipeline_lsp_target_node_policy(gbuf, project_name, right_qn, true, true);
    return left && right && left->id == right->id;
}

/* A semantic join is occurrence-exact only when both producers recorded the
 * same non-empty source span. Byte spans, unlike line numbers, distinguish
 * repeated same-named references/operators on one line. */
static inline bool cbm_pipeline_source_site_present(uint32_t start, uint32_t end) {
    return end > start;
}

static inline bool cbm_pipeline_source_site_legacy(uint32_t start, uint32_t end) {
    return start == 0 && end == 0;
}

static inline bool cbm_pipeline_source_site_eq(uint32_t lhs_start, uint32_t lhs_end,
                                               uint32_t rhs_start, uint32_t rhs_end) {
    return cbm_pipeline_source_site_present(lhs_start, lhs_end) &&
           cbm_pipeline_source_site_present(rhs_start, rhs_end) && lhs_start == rhs_start &&
           lhs_end == rhs_end;
}

static inline bool cbm_pipeline_source_occurrence_eq(uint32_t lhs_start, uint32_t lhs_end,
                                                     CBMSourceOrigin lhs_origin, uint32_t rhs_start,
                                                     uint32_t rhs_end, CBMSourceOrigin rhs_origin) {
    return lhs_origin == rhs_origin &&
           cbm_pipeline_source_site_eq(lhs_start, lhs_end, rhs_start, rhs_end);
}

/* Rank an invocation record for one parser carrier. Exact occurrence identity
 * is stronger than the legacy 0:0 compatibility join. Partial/reversed spans
 * are corrupt metadata and never participate in either class. */
static inline int cbm_pipeline_invocation_site_rank(const CBMResolvedCall *resolved,
                                                    const CBMCall *call) {
    if (!resolved || !call) {
        return 0;
    }
    bool call_has_site =
        cbm_pipeline_source_site_present(call->site_start_byte, call->site_end_byte);
    bool call_is_legacy =
        cbm_pipeline_source_site_legacy(call->site_start_byte, call->site_end_byte);
    if (!call_has_site && !call_is_legacy) {
        return 0;
    }
    if (cbm_pipeline_source_site_present(resolved->site_start_byte, resolved->site_end_byte)) {
        return cbm_pipeline_source_occurrence_eq(call->site_start_byte, call->site_end_byte,
                                                 call->source_origin, resolved->site_start_byte,
                                                 resolved->site_end_byte, resolved->source_origin)
                   ? 2
                   : 0;
    }
    if (!cbm_pipeline_source_site_legacy(resolved->site_start_byte, resolved->site_end_byte)) {
        return 0;
    }
    return call->requires_lsp_resolution || call->source_origin != resolved->source_origin ? 0 : 1;
}

/* A resolver row that proves the call's receiver is a type OUTSIDE the project:
 * PHP `$r->m()` / `R::m()` where `R` is imported from a vendor namespace
 * (#1186). When its target has no graph node, it rules out every name-only
 * fallback: the method of a vendor class is not a same-named project method. */
static inline bool cbm_pipeline_lsp_external_receiver(const CBMResolvedCall *resolved) {
    return resolved && resolved->strategy &&
           strcmp(resolved->strategy, "php_external_receiver") == 0;
}

/* The service-pattern name of a call: its callee text, or, when that names no
 * service and the LSP proved the receiver a vendor class, the vendor method
 * (`GuzzleClient::get` -> `GuzzleHttp.Client.get`). The extractor names a
 * scoped call by its method alone, and such a call never reaches the
 * registry, so the vendor class is its only service evidence (#1186). */
static inline const char *cbm_pipeline_service_name(const CBMCall *call,
                                                    const CBMResolvedCall *external,
                                                    cbm_svc_kind_t *kind) {
    *kind = cbm_service_pattern_match(call->callee_name);
    if (*kind == CBM_SVC_NONE && cbm_pipeline_lsp_external_receiver(external) &&
        external->callee_qn && external->callee_qn[0]) {
        *kind = cbm_service_pattern_match(external->callee_qn);
        if (*kind != CBM_SVC_NONE) {
            return external->callee_qn;
        }
    }
    return call->callee_name;
}

static inline bool cbm_pipeline_invocation_reason_join_strategy(const char *strategy) {
    return strategy &&
           (strcmp(strategy, "lsp_func_ptr") == 0 || strcmp(strategy, "lsp_callable_alias") == 0 ||
            strcmp(strategy, "lsp_dll_resolve") == 0 ||
            strcmp(strategy, "lsp_method_ref_ctor") == 0 ||
            strcmp(strategy, "lsp_method_ref_ctor_synth") == 0 ||
            strcmp(strategy, "lsp_dict_dispatch") == 0 ||
            strcmp(strategy, "lsp_import_alias") == 0 ||
            strcmp(strategy, "lsp_constructor_init") == 0 ||
            strcmp(strategy, "cs_ctor_synthetic") == 0 ||
            strcmp(strategy, "php_method_dynamic") == 0);
}

static inline bool cbm_pipeline_invocation_leaf_matches(const CBMResolvedCall *resolved,
                                                        const CBMCall *call, int site_rank) {
    if (!resolved || !resolved->callee_qn || !call || !call->callee_name) {
        return false;
    }
    const char *resolved_leaf = cbm_lsp_bare_segment(resolved->callee_qn);
    const char *call_leaf = cbm_lsp_bare_segment(call->callee_name);
    if (resolved_leaf && call_leaf && strcmp(resolved_leaf, call_leaf) == 0) {
        return true;
    }

    /* Destructors intentionally join by their exact delete-expression
     * occurrence because the parser carrier starts as a neutral "~" marker. */
    if (site_rank == 2 && call->requires_lsp_resolution && resolved->strategy &&
        strcmp(resolved->strategy, "lsp_destructor") == 0) {
        return true;
    }

    /* Indirect resolvers retain the textual source leaf in reason. */
    return cbm_pipeline_invocation_reason_join_strategy(resolved->strategy) && resolved->reason &&
           call_leaf && strcmp(cbm_lsp_bare_segment(resolved->reason), call_leaf) == 0;
}

/* #606: a sub-floor `php_method_typed_unindexed` row still proves the receiver
 * is not a project class, so a weak short-name fallback must not bind it. A
 * project class with the same simple name keeps the fallback, since the PHP
 * LSP does not follow every cross-file type.
 *
 * The check is three questions, asked by the scan below and by the per-file
 * index (cbm_pipeline_lsp_index_php_receiver_unindexed) in the same words. */

/* Rows read by a per-call scan of a file's engine rows (this check's and the
 * matcher's below), counted inside the scan, whoever asks. */
extern _Atomic uint64_t g_lsp_scan_rows; /* defined in pass_parallel.c */

/* Can this row answer the check at all: an unindexed-receiver row whose callee
 * names a class and a method. */
static inline bool cbm_pipeline_php_unindexed_row(const CBMResolvedCall *rc) {
    if (!rc || rc->kind != CBM_RESOLVED_INVOCATION || !rc->caller_qn || !rc->callee_qn ||
        !rc->strategy || strcmp(rc->strategy, "php_method_typed_unindexed") != 0) {
        return false;
    }
    const char *method_dot = strrchr(rc->callee_qn, '.');
    return method_dot && method_dot != rc->callee_qn &&
           (size_t)(method_dot - rc->callee_qn) < (size_t)CBM_SZ_512;
}

/* Is such a row this call's: the same caller, the same occurrence (or the
 * legacy join) and the same leaf. */
static inline bool cbm_pipeline_php_unindexed_row_is_for(const CBMResolvedCall *rc,
                                                         const CBMCall *call) {
    if (strcmp(rc->caller_qn, call->enclosing_func_qn) != 0) {
        return false;
    }
    int site_rank = cbm_pipeline_invocation_site_rank(rc, call);
    return site_rank != 0 && cbm_pipeline_invocation_leaf_matches(rc, call, site_rank);
}

/* The row's verdict: its receiver class is no type of the project. */
static inline bool cbm_pipeline_php_unindexed_row_verdict(const CBMResolvedCall *rc,
                                                          const cbm_registry_t *registry) {
    char class_qn[CBM_SZ_512];
    size_t class_len = (size_t)(strrchr(rc->callee_qn, '.') - rc->callee_qn);
    memcpy(class_qn, rc->callee_qn, class_len);
    class_qn[class_len] = '\0';
    return !cbm_registry_has_type_named(registry, cbm_lsp_bare_segment(class_qn));
}

/* The first such row of the file, in array order, decides. */
static inline bool cbm_pipeline_php_receiver_type_unindexed(const CBMResolvedCallArray *arr,
                                                            const CBMCall *call,
                                                            const cbm_registry_t *registry) {
    if (!arr || !call || !call->enclosing_func_qn || !call->callee_name) {
        return false;
    }
    atomic_fetch_add_explicit(&g_lsp_scan_rows, (uint64_t)arr->count, memory_order_relaxed);
    for (int i = 0; i < arr->count; i++) {
        const CBMResolvedCall *rc = &arr->items[i];
        if (cbm_pipeline_php_unindexed_row(rc) && cbm_pipeline_php_unindexed_row_is_for(rc, call)) {
            return cbm_pipeline_php_unindexed_row_verdict(rc, registry);
        }
    }
    return false;
}

/* The matcher's row tests, asked by its scan below and by the per-file index
 * (cbm_pipeline_lsp_index_find, pass_parallel.c) in the same words. */

/* Can this row answer a call at all: an invocation row with both names, at or
 * above the confidence floor. */
static inline bool cbm_pipeline_invocation_row(const CBMResolvedCall *rc) {
    return rc->kind == CBM_RESOLVED_INVOCATION && rc->caller_qn && rc->callee_qn &&
           !(rc->confidence < CBM_LSP_CONFIDENCE_FLOOR);
}

/* The tail phase's caller test (JVM callers only): the row's caller and the
 * call's caller share their Class.method tail, or, for a row at the call's
 * exact occurrence, their bare last segment (Kotlin's package-against-file
 * owner names of a top-level function). */
static inline bool cbm_pipeline_invocation_tail_caller_matches(const CBMResolvedCall *rc,
                                                               const CBMCall *call,
                                                               const char *call_tail,
                                                               int site_rank) {
    if (call_tail && cbm_pipeline_qn_class_method_tail_eq(rc->caller_qn, call_tail)) {
        return true;
    }
    if (site_rank != 2) {
        return false;
    }
    const char *resolved_caller = cbm_lsp_bare_segment(rc->caller_qn);
    const char *source_caller = cbm_lsp_bare_segment(call->enclosing_func_qn);
    return resolved_caller && source_caller && strcmp(resolved_caller, source_caller) == 0;
}

/* One more row of the same rank for a best-row choice: the first row stays
 * unless a later one names the same target with a higher confidence; a row
 * with a different target makes the choice ambiguous for good. */
static inline void cbm_pipeline_invocation_fold(const CBMResolvedCall **best, bool *ambiguous,
                                                const CBMResolvedCall *rc, const cbm_gbuf_t *gbuf,
                                                const char *project_name, bool allow_tail_match) {
    if (!*best) {
        *best = rc;
        return;
    }
    if (!cbm_pipeline_invocation_targets_equal((*best)->callee_qn, rc->callee_qn, gbuf,
                                               project_name, allow_tail_match)) {
        *ambiguous = true;
        return;
    }
    if (rc->confidence > (*best)->confidence) {
        *best = rc;
    }
}

/* Look up the highest-confidence LSP-resolved call entry whose caller QN
 * matches the textual call's enclosing function and whose callee QN
 * short-name matches the textual callee. Returns a pointer into `arr`
 * or NULL if no qualifying entry exists.
 *
 * Match rule:
 *   1. exact caller_qn + callee short-name match wins first;
 *   2. if no exact caller match exists AND allow_tail_match is set
 *      (JVM callers only, see cbm_pipeline_lsp_allow_tail_match), a
 *      unique Class.method tail match may win; an occurrence-exact row may
 *      also reconcile Kotlin's package-vs-file top-level owner QNs when their
 *      bare caller leaves agree;
 *   3. ambiguous tails return NULL so the registry fallback stays in
 *      control.
 *
 * Qualified static callees (e.g. Perl `Pkg::sub`) are reduced to their
 * bare last segment by cbm_lsp_bare_segment before matching.
 *
 * The pointer returned aliases into `arr` and stays valid as long as the
 * underlying CBMFileResult is alive.
 *
 * This reads every row of the file for one call. Both resolvers ask through
 * the per-file index (cbm_pipeline_lsp_index_find, pass_parallel.c), which
 * comes here only where the index may not hold the answer; g_lsp_scan_rows
 * counts the rows read here, whoever asks. */

static inline const CBMResolvedCall *cbm_pipeline_find_lsp_resolution_in_graph(
    const CBMResolvedCallArray *arr, const CBMCall *call, bool allow_tail_match,
    const cbm_gbuf_t *gbuf, const char *project_name) {
    if (!arr || arr->count == 0 || !call) {
        return NULL;
    }
    if (!call->enclosing_func_qn || !call->callee_name) {
        return NULL;
    }
    atomic_fetch_add_explicit(&g_lsp_scan_rows, (uint64_t)arr->count, memory_order_relaxed);

    const CBMResolvedCall *best_exact_caller = NULL;
    int best_exact_caller_rank = 0;
    bool exact_caller_ambiguous = false;
    for (int i = 0; i < arr->count; i++) {
        const CBMResolvedCall *rc = &arr->items[i];
        if (!cbm_pipeline_invocation_row(rc)) {
            continue;
        }
        if (strcmp(rc->caller_qn, call->enclosing_func_qn) != 0) {
            continue;
        }
        int site_rank = cbm_pipeline_invocation_site_rank(rc, call);
        if (site_rank == 0 || !cbm_pipeline_invocation_leaf_matches(rc, call, site_rank)) {
            continue;
        }
        if (!best_exact_caller || site_rank > best_exact_caller_rank) {
            best_exact_caller = rc;
            best_exact_caller_rank = site_rank;
            exact_caller_ambiguous = false;
            continue;
        }
        if (site_rank < best_exact_caller_rank) {
            continue;
        }
        if (!cbm_pipeline_invocation_targets_equal(best_exact_caller->callee_qn, rc->callee_qn,
                                                   gbuf, project_name, allow_tail_match)) {
            exact_caller_ambiguous = true;
            continue;
        }
        if (rc->confidence > best_exact_caller->confidence) {
            best_exact_caller = rc;
        }
    }
    if (best_exact_caller) {
        return exact_caller_ambiguous ? NULL : best_exact_caller;
    }
    if (!allow_tail_match) {
        return NULL;
    }

    const char *call_tail = cbm_pipeline_qn_class_method_tail(call->enclosing_func_qn);
    atomic_fetch_add_explicit(&g_lsp_scan_rows, (uint64_t)arr->count, memory_order_relaxed);

    const CBMResolvedCall *best_tail_exact = NULL;
    const CBMResolvedCall *best_tail_legacy = NULL;
    bool tail_exact_ambiguous = false;
    bool tail_legacy_ambiguous = false;
    for (int i = 0; i < arr->count; i++) {
        const CBMResolvedCall *rc = &arr->items[i];
        if (!cbm_pipeline_invocation_row(rc)) {
            continue;
        }
        int site_rank = cbm_pipeline_invocation_site_rank(rc, call);
        if (site_rank == 0) {
            continue;
        }
        if (!cbm_pipeline_invocation_tail_caller_matches(rc, call, call_tail, site_rank) ||
            !cbm_pipeline_invocation_leaf_matches(rc, call, site_rank)) {
            continue;
        }
        cbm_pipeline_invocation_fold(site_rank == 2 ? &best_tail_exact : &best_tail_legacy,
                                     site_rank == 2 ? &tail_exact_ambiguous
                                                    : &tail_legacy_ambiguous,
                                     rc, gbuf, project_name, allow_tail_match);
    }
    if (best_tail_exact) {
        return tail_exact_ambiguous ? NULL : best_tail_exact;
    }
    return tail_legacy_ambiguous ? NULL : best_tail_legacy;
}

/* Graph-free compatibility entry point for resolver unit tests. Raw distinct
 * targets remain ambiguous because no materialized-node identity is available. */
static inline const CBMResolvedCall *cbm_pipeline_find_lsp_resolution(
    const CBMResolvedCallArray *arr, const CBMCall *call, bool allow_tail_match) {
    return cbm_pipeline_find_lsp_resolution_in_graph(arr, call, allow_tail_match, NULL, NULL);
}

static inline bool cbm_pipeline_reference_reason_matches(const CBMResolvedCall *resolved,
                                                         const char *reference_leaf) {
    if (!resolved || !resolved->strategy || !resolved->reason || !reference_leaf) {
        return false;
    }
    bool reason_join_strategy = strcmp(resolved->strategy, "php_method_dynamic") == 0 ||
                                strcmp(resolved->strategy, "php_static_magic_reference") == 0 ||
                                strcmp(resolved->strategy, "php_invokable_reference") == 0 ||
                                strcmp(resolved->strategy, "lsp_callable_alias") == 0 ||
                                strcmp(resolved->strategy, "lsp_callable_value") == 0 ||
                                strcmp(resolved->strategy, "lsp_callable_value_reference") == 0;
    return reason_join_strategy &&
           strcmp(cbm_lsp_bare_segment(resolved->reason), reference_leaf) == 0;
}

static inline const cbm_gbuf_node_t *cbm_pipeline_lsp_target_node(const cbm_gbuf_t *gbuf,
                                                                  const char *project_name,
                                                                  const char *callee_qn,
                                                                  bool allow_tail_match) {
    return cbm_pipeline_lsp_target_node_policy(gbuf, project_name, callee_qn, allow_tail_match,
                                               true);
}

/* External Kotlin protocol carriers must resolve to the exact semantic target.
 * A project-qualified retry is still exact, but Class.method and unique-leaf
 * fallbacks could bind `kotlin.IntArray.iterator` to an unrelated project
 * method and are therefore deliberately disabled. */
static inline const cbm_gbuf_node_t *cbm_pipeline_lsp_target_node_strict(const cbm_gbuf_t *gbuf,
                                                                         const char *project_name,
                                                                         const char *callee_qn,
                                                                         bool allow_tail_match) {
    (void)allow_tail_match;
    return cbm_pipeline_lsp_target_node_policy(gbuf, project_name, callee_qn, false, false);
}

/* Keep exact-only lookup scoped to known external Kotlin namespaces. Project
 * callable aliases and operators still need the normal JVM QN reconciliation
 * path, while unresolved synthetic carriers remain fail-closed at the caller. */
static inline bool cbm_pipeline_kotlin_external_target(CBMLanguage lang, const char *callee_qn) {
    if (lang != CBM_LANG_KOTLIN || !callee_qn) {
        return false;
    }
    return strncmp(callee_qn, "kotlin.", strlen("kotlin.")) == 0 ||
           strncmp(callee_qn, "java.", strlen("java.")) == 0 ||
           strncmp(callee_qn, "javax.", strlen("javax.")) == 0;
}

/* Java: the LSP typed the receiver as a type OUTSIDE the project (a JDK or
 * library class, `lsp_external`), so the callee is `java.util.Optional.map`
 * and no project method. Without this gate the tail/unique-leaf node policy
 * and then the textual registry bound such a call to whatever project method
 * shares the leaf (`Optional.map` -> `Filters.map`). Such a call gets no
 * CALLS edge, as #2053 does for Rust. Pure; unit-tested. */
static inline bool cbm_pipeline_java_external_target(CBMLanguage lang, const CBMResolvedCall *lsp) {
    return lang == CBM_LANG_JAVA && lsp && lsp->strategy &&
           strcmp(lsp->strategy, "lsp_external") == 0 && lsp->callee_qn &&
           strchr(lsp->callee_qn, '.') != NULL;
}

/* Rust (#2053): true when the Rust LSP positively resolved a call to a
 * registered symbol that lives OUTSIDE the project — a std/core/alloc seed
 * method (`root.join()` on `root: &Path` -> std.path.Path.join) or a seeded
 * crate API. Such a row has no graph node, and before this gate the callers
 * then fell back to the textual registry, which bound the call to whatever
 * project method shares the leaf name (EvidenceTier::join, unique_name).
 *
 * The evidence is the strategy plus the QN's namespace. The listed strategies
 * emit the QN of a function the LSP registry actually holds; project defs are
 * registered under their project-prefixed QNs, so a registered QN outside the
 * project prefix is an embedded seed by construction. A project-prefixed QN
 * that merely failed the gbuf lookup is NOT external and keeps the #1085
 * registry fallback, as does every unresolved/unknown-receiver row (those
 * never reach the callers: they sit below CBM_LSP_CONFIDENCE_FLOOR).
 * Rust-only: suppressors stay per-language. Pure; unit-tested. */
static inline bool cbm_pipeline_rust_external_target(CBMLanguage lang, const char *strategy,
                                                     const char *callee_qn,
                                                     const char *project_name) {
    if (lang != CBM_LANG_RUST || !strategy || !callee_qn || !callee_qn[0] || !project_name ||
        !project_name[0]) {
        return false;
    }
    static const char *const registered_target_strategies[] = {
        "lsp_method_dispatch", "lsp_trait_dispatch", "lsp_deref_dispatch", "lsp_bound_dispatch",
        "lsp_direct",          "lsp_ufcs",           "lsp_constructor",
    };
    bool registered_target = false;
    for (size_t i = 0;
         i < sizeof(registered_target_strategies) / sizeof(registered_target_strategies[0]); i++) {
        if (strcmp(strategy, registered_target_strategies[i]) == 0) {
            registered_target = true;
            break;
        }
    }
    if (!registered_target) {
        return false;
    }
    size_t proj_len = strlen(project_name);
    return !(strncmp(callee_qn, project_name, proj_len) == 0 && callee_qn[proj_len] == '.');
}

/* Resolvers may report one graph target both project-relative and already
 * project-prefixed. Raw string inequality is not ambiguity when both spellings
 * resolve to the same materialized node; conversely, if both nodes exist they
 * remain distinct and the reference must fail closed. */
static inline bool cbm_pipeline_reference_targets_equal(const char *left_qn, const char *right_qn,
                                                        const cbm_gbuf_t *gbuf,
                                                        const char *project_name,
                                                        bool allow_tail_match) {
    if (!left_qn || !right_qn) {
        return false;
    }
    if (strcmp(left_qn, right_qn) == 0) {
        return true;
    }
    if (!gbuf || !project_name) {
        return false;
    }
    /* Caller-tail fallback helps JVM rows find a materialized target, but it is
     * not proof that two distinct semantic target QNs denote the same symbol.
     * Equivalence is deliberately stricter: collapse only direct and
     * project-prefix spellings of one graph node, otherwise stay ambiguous. */
    (void)allow_tail_match;
    const cbm_gbuf_node_t *left = cbm_pipeline_lsp_target_node(gbuf, project_name, left_qn, false);
    const cbm_gbuf_node_t *right =
        cbm_pipeline_lsp_target_node(gbuf, project_name, right_qn, false);
    return left && right && left->id == right->id;
}

typedef struct {
    const CBMResolvedCall *row;
    int original_index;
} cbm_pipeline_lsp_reference_index_entry_t;

typedef struct {
    cbm_pipeline_lsp_reference_index_entry_t *entries;
    int count;
} cbm_pipeline_lsp_reference_index_t;

/* Sort by exact occurrence while retaining extraction order within one site.
 * The final ordinal key is intentional: confidence ties keep the first row,
 * so an unstable qsort tie must not silently change semantic selection. */
static inline int cbm_pipeline_lsp_reference_index_entry_cmp(const void *left_ptr,
                                                             const void *right_ptr) {
    const cbm_pipeline_lsp_reference_index_entry_t *left =
        (const cbm_pipeline_lsp_reference_index_entry_t *)left_ptr;
    const cbm_pipeline_lsp_reference_index_entry_t *right =
        (const cbm_pipeline_lsp_reference_index_entry_t *)right_ptr;
    if (left->row->source_origin != right->row->source_origin) {
        return left->row->source_origin < right->row->source_origin ? -1 : 1;
    }
    if (left->row->site_start_byte != right->row->site_start_byte) {
        return left->row->site_start_byte < right->row->site_start_byte ? -1 : 1;
    }
    if (left->row->site_end_byte != right->row->site_end_byte) {
        return left->row->site_end_byte < right->row->site_end_byte ? -1 : 1;
    }
    if (left->original_index == right->original_index) {
        return 0;
    }
    return left->original_index < right->original_index ? -1 : 1;
}

/* Build one compact pointer index per extracted file. Invocation rows cannot
 * participate in CALL_REFERENCE matching and are excluded. False means only
 * allocation failure; callers must then use the unchanged linear matcher. */
static inline bool cbm_pipeline_lsp_reference_index_build(
    const CBMResolvedCallArray *arr, cbm_pipeline_lsp_reference_index_t *index) {
    if (!index) {
        return false;
    }
    index->entries = NULL;
    index->count = 0;
    if (!arr || arr->count <= 0) {
        return true;
    }

    int reference_count = 0;
    for (int i = 0; i < arr->count; i++) {
        if (arr->items[i].kind == CBM_RESOLVED_CALL_REFERENCE) {
            reference_count++;
        }
    }
    if (reference_count == 0) {
        return true;
    }
    if ((size_t)reference_count > SIZE_MAX / sizeof(cbm_pipeline_lsp_reference_index_entry_t)) {
        return false;
    }

    cbm_pipeline_lsp_reference_index_entry_t *entries =
        (cbm_pipeline_lsp_reference_index_entry_t *)malloc((size_t)reference_count *
                                                           sizeof(*entries));
    if (!entries) {
        return false;
    }
    int next = 0;
    for (int i = 0; i < arr->count; i++) {
        if (arr->items[i].kind != CBM_RESOLVED_CALL_REFERENCE) {
            continue;
        }
        entries[next].row = &arr->items[i];
        entries[next].original_index = i;
        next++;
    }
    qsort(entries, (size_t)reference_count, sizeof(*entries),
          cbm_pipeline_lsp_reference_index_entry_cmp);
    index->entries = entries;
    index->count = reference_count;
    return true;
}

static inline void cbm_pipeline_lsp_reference_index_free(
    cbm_pipeline_lsp_reference_index_t *index) {
    if (!index) {
        return;
    }
    free(index->entries);
    index->entries = NULL;
    index->count = 0;
}

static inline int cbm_pipeline_lsp_reference_site_cmp_usage(const CBMResolvedCall *row,
                                                            const CBMUsage *usage) {
    if (row->source_origin != usage->source_origin) {
        return row->source_origin < usage->source_origin ? -1 : 1;
    }
    if (row->site_start_byte != usage->site_start_byte) {
        return row->site_start_byte < usage->site_start_byte ? -1 : 1;
    }
    if (row->site_end_byte != usage->site_end_byte) {
        return row->site_end_byte < usage->site_end_byte ? -1 : 1;
    }
    return 0;
}

static inline const CBMResolvedCall *cbm_pipeline_lsp_reference_view_row(
    const CBMResolvedCallArray *arr, const cbm_pipeline_lsp_reference_index_entry_t *entries,
    int first, int offset) {
    return entries ? entries[first + offset].row : &arr->items[first + offset];
}

/* Look up the highest-confidence LSP resolution for a callable reference.
 * Reference records intentionally use a separate kind from invocations: an
 * explicit `Type::method`/`obj::method`, PHP first-class callable, or an exact
 * TS function-value argument denotes a function value and must never enter
 * the CALLS pipeline.
 *
 * Exact enclosing-function matches win. The unique Class.method caller-tail
 * fallback is admitted only when the caller opted into the existing JVM-only
 * rule via `allow_tail_match`; ambiguity returns NULL so the usage pipeline can
 * fall back to the textual registry without fabricating a semantic match.
 *
 * `entries` is either NULL for the original full-array fallback or a sorted
 * occurrence slice. The matching body is deliberately shared so indexing
 * cannot diverge on caller, reason, ambiguity, target identity, or confidence. */
static inline const CBMResolvedCall *cbm_pipeline_find_lsp_reference_view_in_graph(
    const CBMResolvedCallArray *arr, const cbm_pipeline_lsp_reference_index_entry_t *entries,
    int first, int row_count, const CBMUsage *usage, bool allow_tail_match, const cbm_gbuf_t *gbuf,
    const char *project_name) {
    if ((!entries && !arr) || row_count <= 0 || !usage || !usage->enclosing_func_qn ||
        !usage->ref_name) {
        return NULL;
    }

    const char *ref_leaf = cbm_lsp_bare_segment(usage->ref_name);
    if (!ref_leaf || !ref_leaf[0]) {
        return NULL;
    }

    const CBMResolvedCall *best_exact = NULL;
    bool exact_ambiguous = false;
    for (int i = 0; i < row_count; i++) {
        cbm_pipeline_lsp_reference_lookup_test_note_row();
        const CBMResolvedCall *rc = cbm_pipeline_lsp_reference_view_row(arr, entries, first, i);
        if (rc->kind != CBM_RESOLVED_CALL_REFERENCE || !rc->caller_qn || !rc->callee_qn ||
            rc->confidence < CBM_LSP_CONFIDENCE_FLOOR) {
            continue;
        }
        if (strcmp(rc->caller_qn, usage->enclosing_func_qn) != 0 ||
            !cbm_pipeline_source_occurrence_eq(usage->site_start_byte, usage->site_end_byte,
                                               usage->source_origin, rc->site_start_byte,
                                               rc->site_end_byte, rc->source_origin)) {
            continue;
        }
        bool name_matches = strcmp(cbm_lsp_bare_segment(rc->callee_qn), ref_leaf) == 0;
        bool semantic_reason_matches = cbm_pipeline_reference_reason_matches(rc, ref_leaf);
        if (!name_matches && !semantic_reason_matches) {
            continue;
        }
        if (!best_exact) {
            best_exact = rc;
            continue;
        }
        if (!cbm_pipeline_reference_targets_equal(best_exact->callee_qn, rc->callee_qn, gbuf,
                                                  project_name, allow_tail_match)) {
            exact_ambiguous = true;
            continue;
        }
        if (rc->confidence > best_exact->confidence) {
            best_exact = rc;
        }
    }
    if (best_exact || !allow_tail_match) {
        return exact_ambiguous ? NULL : best_exact;
    }

    const char *caller_tail = cbm_pipeline_qn_class_method_tail(usage->enclosing_func_qn);
    if (!caller_tail) {
        return NULL;
    }

    const CBMResolvedCall *best_tail = NULL;
    bool tail_ambiguous = false;
    for (int i = 0; i < row_count; i++) {
        cbm_pipeline_lsp_reference_lookup_test_note_row();
        const CBMResolvedCall *rc = cbm_pipeline_lsp_reference_view_row(arr, entries, first, i);
        if (rc->kind != CBM_RESOLVED_CALL_REFERENCE || !rc->caller_qn || !rc->callee_qn ||
            rc->confidence < CBM_LSP_CONFIDENCE_FLOOR) {
            continue;
        }
        if (!cbm_pipeline_qn_class_method_tail_eq(rc->caller_qn, caller_tail) ||
            !cbm_pipeline_source_occurrence_eq(usage->site_start_byte, usage->site_end_byte,
                                               usage->source_origin, rc->site_start_byte,
                                               rc->site_end_byte, rc->source_origin)) {
            continue;
        }
        bool name_matches = strcmp(cbm_lsp_bare_segment(rc->callee_qn), ref_leaf) == 0;
        bool semantic_reason_matches = cbm_pipeline_reference_reason_matches(rc, ref_leaf);
        if (!name_matches && !semantic_reason_matches) {
            continue;
        }
        if (!best_tail) {
            best_tail = rc;
            continue;
        }
        if (!cbm_pipeline_reference_targets_equal(best_tail->callee_qn, rc->callee_qn, gbuf,
                                                  project_name, allow_tail_match)) {
            tail_ambiguous = true;
            continue;
        }
        if (rc->confidence > best_tail->confidence) {
            best_tail = rc;
        }
    }
    return tail_ambiguous ? NULL : best_tail;
}

/* Full-array compatibility/fallback path. Allocation failure in either
 * materializer deliberately lands here rather than dropping semantic edges. */
static inline const CBMResolvedCall *cbm_pipeline_find_lsp_reference_in_graph(
    const CBMResolvedCallArray *arr, const CBMUsage *usage, bool allow_tail_match,
    const cbm_gbuf_t *gbuf, const char *project_name) {
    int count = arr ? arr->count : 0;
    return cbm_pipeline_find_lsp_reference_view_in_graph(arr, NULL, 0, count, usage,
                                                         allow_tail_match, gbuf, project_name);
}

/* Binary-search the exact (origin,start,end) occurrence, then run the shared
 * matcher only over that stable-order slice. A NULL index means construction
 * failed and selects the original linear fallback above. */
static inline const CBMResolvedCall *cbm_pipeline_find_lsp_reference_indexed_in_graph(
    const CBMResolvedCallArray *arr, const cbm_pipeline_lsp_reference_index_t *index,
    const CBMUsage *usage, bool allow_tail_match, const cbm_gbuf_t *gbuf,
    const char *project_name) {
    if (!index) {
        return cbm_pipeline_find_lsp_reference_in_graph(arr, usage, allow_tail_match, gbuf,
                                                        project_name);
    }
    if (!usage || !usage->enclosing_func_qn || !usage->ref_name || index->count <= 0) {
        return NULL;
    }

    int low = 0;
    int high = index->count;
    while (low < high) {
        int middle = low + (high - low) / 2;
        if (cbm_pipeline_lsp_reference_site_cmp_usage(index->entries[middle].row, usage) < 0) {
            low = middle + 1;
        } else {
            high = middle;
        }
    }
    int first = low;
    high = index->count;
    while (low < high) {
        int middle = low + (high - low) / 2;
        if (cbm_pipeline_lsp_reference_site_cmp_usage(index->entries[middle].row, usage) <= 0) {
            low = middle + 1;
        } else {
            high = middle;
        }
    }
    int row_count = low - first;
    return cbm_pipeline_find_lsp_reference_view_in_graph(
        arr, index->entries, first, row_count, usage, allow_tail_match, gbuf, project_name);
}

/* String-strict helper retained for unit tests and callers without a graph.
 * Production edge materialization uses the graph-aware variant above. */
static inline const CBMResolvedCall *cbm_pipeline_find_lsp_reference(
    const CBMResolvedCallArray *arr, const CBMUsage *usage, bool allow_tail_match) {
    return cbm_pipeline_find_lsp_reference_in_graph(arr, usage, allow_tail_match, NULL, NULL);
}

/* ── C member access: bind a field through its owner ─────────────────
 *
 * The member half of `a.b` / `a->b` is not a name in any scope: only the type
 * of `a` gives `b` a meaning. The C LSP publishes that as FIELD_REFERENCE rows,
 * one per (enclosing function, owner field). The usage and read/write
 * resolvers join them by enclosing function and member name, which is exactly
 * the granularity of the function -> Field edge they emit. */

/* FIELD_REFERENCE rows sorted by (caller, member name, target). A NULL `rows`
 * with a nonzero source array means the allocation failed and lookups scan the
 * array instead, so no typed edge is ever lost to an index. */
typedef struct {
    const CBMResolvedCall **rows;
    int count;
} cbm_pipeline_lsp_field_index_t;

static inline bool cbm_pipeline_lsp_field_row_usable(const CBMResolvedCall *row) {
    return row->kind == CBM_RESOLVED_FIELD_REFERENCE && row->caller_qn && row->callee_qn &&
           row->confidence >= CBM_LSP_CONFIDENCE_FLOOR;
}

static inline int cbm_pipeline_lsp_field_key_cmp(const CBMResolvedCall *row, const char *caller_qn,
                                                 const char *member) {
    int by_caller = strcmp(row->caller_qn, caller_qn);
    return by_caller != 0 ? by_caller : strcmp(cbm_lsp_bare_segment(row->callee_qn), member);
}

static inline int cbm_pipeline_lsp_field_row_cmp(const void *left_ptr, const void *right_ptr) {
    const CBMResolvedCall *left = *(const CBMResolvedCall *const *)left_ptr;
    const CBMResolvedCall *right = *(const CBMResolvedCall *const *)right_ptr;
    int by_key = cbm_pipeline_lsp_field_key_cmp(left, right->caller_qn,
                                                cbm_lsp_bare_segment(right->callee_qn));
    return by_key != 0 ? by_key : strcmp(left->callee_qn, right->callee_qn);
}

/* False means only allocation failure; lookups then take the linear path. */
static inline bool cbm_pipeline_lsp_field_index_build(const CBMResolvedCallArray *arr,
                                                      cbm_pipeline_lsp_field_index_t *index) {
    index->rows = NULL;
    index->count = 0;
    int field_count = 0;
    for (int i = 0; arr && i < arr->count; i++) {
        if (cbm_pipeline_lsp_field_row_usable(&arr->items[i])) {
            field_count++;
        }
    }
    if (field_count == 0) {
        return true;
    }
    const CBMResolvedCall **rows = (const CBMResolvedCall **)cbm_alloc(
        CBM_MEM_CLASS_EXTRACT, (size_t)field_count * sizeof(*rows));
    if (!rows) {
        return false;
    }
    int next = 0;
    for (int i = 0; i < arr->count; i++) {
        if (cbm_pipeline_lsp_field_row_usable(&arr->items[i])) {
            rows[next++] = &arr->items[i];
        }
    }
    qsort(rows, (size_t)field_count, sizeof(*rows), cbm_pipeline_lsp_field_row_cmp);
    index->rows = rows;
    index->count = field_count;
    return true;
}

static inline void cbm_pipeline_lsp_field_index_free(cbm_pipeline_lsp_field_index_t *index) {
    cbm_free(CBM_MEM_CLASS_EXTRACT, (void *)index->rows);
    index->rows = NULL;
    index->count = 0;
}

/* Walks the owner rows of one (function, member name). `index` NULL selects
 * the linear scan over `arr`. */
typedef struct {
    const cbm_pipeline_lsp_field_index_t *index;
    const CBMResolvedCallArray *arr;
    const char *caller_qn;
    const char *member;
    int next;
} cbm_pipeline_lsp_field_cursor_t;

static inline cbm_pipeline_lsp_field_cursor_t cbm_pipeline_lsp_field_cursor(
    const CBMResolvedCallArray *arr, const cbm_pipeline_lsp_field_index_t *index,
    const char *caller_qn, const char *member) {
    cbm_pipeline_lsp_field_cursor_t cursor = {index, arr, caller_qn, member, 0};
    if (index && caller_qn && member) {
        int low = 0;
        int high = index->count;
        while (low < high) {
            int middle = low + (high - low) / 2;
            if (cbm_pipeline_lsp_field_key_cmp(index->rows[middle], caller_qn, member) < 0) {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        cursor.next = low;
    }
    return cursor;
}

static inline const CBMResolvedCall *cbm_pipeline_lsp_field_next(
    cbm_pipeline_lsp_field_cursor_t *cursor) {
    if (!cursor->caller_qn || !cursor->member) {
        return NULL;
    }
    if (cursor->index) {
        if (cursor->next >= cursor->index->count) {
            return NULL;
        }
        const CBMResolvedCall *row = cursor->index->rows[cursor->next];
        if (cbm_pipeline_lsp_field_key_cmp(row, cursor->caller_qn, cursor->member) != 0) {
            return NULL;
        }
        cursor->next++;
        return row;
    }
    while (cursor->arr && cursor->next < cursor->arr->count) {
        const CBMResolvedCall *row = &cursor->arr->items[cursor->next++];
        if (cbm_pipeline_lsp_field_row_usable(row) &&
            cbm_pipeline_lsp_field_key_cmp(row, cursor->caller_qn, cursor->member) == 0) {
            return row;
        }
    }
    return NULL;
}

/* The graph node of an owner row, or NULL when the owner is not a project
 * Field (a libc struct, say). Exact QN only: a name fallback here would undo
 * the typing the row carries. */
static inline const cbm_gbuf_node_t *cbm_pipeline_lsp_field_node(const cbm_gbuf_t *gbuf,
                                                                 const char *project_name,
                                                                 const CBMResolvedCall *row) {
    const cbm_gbuf_node_t *node =
        cbm_pipeline_lsp_target_node_policy(gbuf, project_name, row->callee_qn, false, false);
    return node && node->label && strcmp(node->label, "Field") == 0 ? node : NULL;
}

/* The Field a C/C++ member call (`cb.close(ctx)`) lands on, decided by the
 * type of its object: among the owner rows of (enclosing function, member
 * name) that name a project Field, the one with the smallest QN, so the
 * sequential scan and the sorted index agree. *typed says whether the LSP
 * typed the object at all; NULL with *typed set means "typed, and no project
 * Field is meant", NULL without it means the caller may try the member name. */
static inline const cbm_gbuf_node_t *cbm_pipeline_c_member_call_field(
    const CBMResolvedCallArray *arr, const cbm_pipeline_lsp_field_index_t *index,
    const cbm_gbuf_t *gbuf, const char *project_name, const char *enclosing_func_qn,
    const char *callee_text, bool *typed) {
    cbm_pipeline_lsp_field_cursor_t owners = cbm_pipeline_lsp_field_cursor(
        arr, index, enclosing_func_qn, cbm_lsp_bare_segment(callee_text));
    const cbm_gbuf_node_t *best = NULL;
    const CBMResolvedCall *owner;
    *typed = false;
    while ((owner = cbm_pipeline_lsp_field_next(&owners)) != NULL) {
        *typed = true;
        const cbm_gbuf_node_t *field = cbm_pipeline_lsp_field_node(gbuf, project_name, owner);
        if (field && (!best || strcmp(field->qualified_name, best->qualified_name) < 0)) {
            best = field;
        }
    }
    return best;
}

/* Confidence of a member call bound by the type of its object, and of one
 * bound because the project holds exactly one Field of that name. */
#define CBM_CONF_MEMBER_TYPED 0.95
#define CBM_CONF_MEMBER_UNIQUE 0.75

/* The complete rule for a C/C++ member call: the Field the object's type
 * names; for an object the LSP could not type, the one Field of that name in
 * the project, where allow_unique_name says the file follows the C member rule
 * (cbm_c_member_rule_file) -- in other C++ files an untyped `u->size()` is a
 * method of a type the project does not hold far more often than a call
 * through some struct's member; otherwise NULL. On a hit *res is rewritten to
 * that Field. */
static inline const cbm_gbuf_node_t *cbm_pipeline_c_member_call_resolve(
    const CBMResolvedCallArray *arr, const cbm_pipeline_lsp_field_index_t *index,
    const cbm_gbuf_t *gbuf, const cbm_registry_t *registry, const char *project_name,
    const char *enclosing_func_qn, const char *callee_text, bool allow_unique_name,
    cbm_resolution_t *res) {
    bool typed = false;
    const cbm_gbuf_node_t *field = cbm_pipeline_c_member_call_field(
        arr, index, gbuf, project_name, enclosing_func_qn, callee_text, &typed);
    if (!field && !typed && allow_unique_name) {
        const char *only =
            cbm_registry_unique_field_qn(registry, cbm_lsp_bare_segment(callee_text));
        field = only ? cbm_gbuf_find_by_qn(gbuf, only) : NULL;
    }
    if (field) {
        res->qualified_name = field->qualified_name;
        res->strategy = typed ? "lsp_field_access" : "unique_name";
        res->confidence = typed ? CBM_CONF_MEMBER_TYPED : CBM_CONF_MEMBER_UNIQUE;
        res->candidate_count = SKIP_ONE;
    }
    return field;
}

/* Resolve an LSP-emitted callee_qn to a graph-buffer node.
 *
 * Per-file LSPs sometimes emit `callee_qn` as the raw package-shaped
 * import path the source code uses rather than the project-qualified QN
 * the gbuf actually stores. The fallback rule is:
 *   1. try the LSP-emitted QN as-is;
 *   2. retry with `<project>.<callee_qn>` when needed;
 *   3. if both fail AND allow_tail_match is set (JVM callers only, see
 *      cbm_pipeline_lsp_allow_tail_match), use the exact node-name index
 *      to narrow candidates by short method name and accept exactly one
 *      Function/Method whose qualified_name has the same Class.method
 *      tail;
 *   4. when a package-shaped top-level JVM QN cannot share a tail with the
 *      graph's file-shaped QN, accept one globally unique callable short name.
 *
 * Returns the matching node, or NULL if neither lookup hits. */
/* Tail-match cost counters (#1669).
 *
 * The scan below is the one candidate loop in the resolve path with NO cap —
 * cbm_registry_resolve bails at REG_MAX_CANDIDATES=256, this does not. Its
 * candidate set is every node sharing a short name, which grows with the
 * corpus, so `candidates scanned` is the quantity that turns resolve from O(n)
 * into O(n^2). Counted always (two relaxed adds), surfaced by pass_parallel at
 * end of resolve: a candidates/lookup ratio that grows with corpus size IS the
 * regression, visible in one run. */
extern _Atomic uint64_t g_lsp_tail_lookups;
extern _Atomic uint64_t g_lsp_tail_candidates;

static inline const cbm_gbuf_node_t *cbm_pipeline_lsp_target_node_policy(
    const cbm_gbuf_t *gbuf, const char *project_name, const char *callee_qn, bool allow_tail_match,
    bool allow_unique_callable_fallback) {
    if (!gbuf || !callee_qn) {
        return NULL;
    }
    const cbm_gbuf_node_t *direct = cbm_gbuf_find_by_qn(gbuf, callee_qn);
    if (direct) {
        return direct;
    }
    /* Exact retries, in tie-rule order (CBM_MACRO_QN_SUFFIX): the definition
     * first -- the QN as given, then with the project prefix -- and only when
     * neither names a node the C-preprocessor macro of that name, in the same
     * two spellings. The macro case is a prototype the C resolver knows whose
     * only node in the graph is its rename macro (`extern T f(...);` plus
     * `#define f f_v2`). One buffer, "<project>.<callee_qn>#macro", serves all
     * three retries. */
    size_t proj_len = (project_name && project_name[0]) ? strlen(project_name) : 0;
    size_t callee_len = strlen(callee_qn);
    size_t suffix_len = sizeof(CBM_MACRO_QN_SUFFIX) - 1U;
    bool add_prefix = proj_len > 0 && !(strncmp(callee_qn, project_name, proj_len) == 0 &&
                                        callee_qn[proj_len] == '.');
    if (proj_len <= SIZE_MAX - callee_len - suffix_len - 2U) {
        char *buf = (char *)malloc(proj_len + 1U + callee_len + suffix_len + 1U);
        if (buf) {
            char *own = buf + proj_len + 1U; /* callee_qn inside the buffer */
            if (proj_len > 0) {
                memcpy(buf, project_name, proj_len);
            }
            buf[proj_len] = '.';
            memcpy(own, callee_qn, callee_len + 1U);
            const cbm_gbuf_node_t *hit = add_prefix ? cbm_gbuf_find_by_qn(gbuf, buf) : NULL;
            if (!hit) {
                memcpy(own + callee_len, CBM_MACRO_QN_SUFFIX, suffix_len + 1U);
                hit = cbm_gbuf_find_by_qn(gbuf, own);
                if (!hit && add_prefix) {
                    hit = cbm_gbuf_find_by_qn(gbuf, buf);
                }
            }
            free(buf);
            if (hit) {
                return hit;
            }
        }
    }
    if (!allow_tail_match) {
        return NULL;
    }

    const char *short_name = strrchr(callee_qn, '.');
    short_name = short_name ? short_name + SKIP_ONE : callee_qn;
    const char *callee_tail = cbm_pipeline_qn_class_method_tail(callee_qn);
    if (!callee_tail) {
        return NULL;
    }
    const cbm_gbuf_node_t **hits = NULL;
    int hit_count = 0;
    if (cbm_gbuf_find_by_name(gbuf, short_name, &hits, &hit_count) != 0 || hit_count == 0) {
        return NULL;
    }
    atomic_fetch_add_explicit(&g_lsp_tail_lookups, 1, memory_order_relaxed);
    atomic_fetch_add_explicit(&g_lsp_tail_candidates, (uint64_t)hit_count, memory_order_relaxed);

    const cbm_gbuf_node_t *match = NULL;
    const cbm_gbuf_node_t *unique_callable = NULL;
    bool tail_ambiguous = false;
    bool callable_ambiguous = false;
    for (int i = 0; i < hit_count; i++) {
        const cbm_gbuf_node_t *cand = hits[i];
        if (!cand || !cand->label || !cand->qualified_name) {
            continue;
        }
        if (strcmp(cand->label, "Function") != 0 && strcmp(cand->label, "Method") != 0) {
            continue;
        }
        /* A generated member (a Java record's implicit accessor) is registered
         * by qualified name only: it joins through its owner's Class.method
         * tail below, never on its leaf name alone -- `Objects.nonNull(x)` is
         * no call of some record's nonNull(). Nor does it make a same-named
         * callable ambiguous: the leaf fallback sees the graph as if it were
         * not there. */
        if (!cbm_node_props_generated(cand->properties_json)) {
            if (!unique_callable) {
                unique_callable = cand;
            } else if (unique_callable->id != cand->id) {
                callable_ambiguous = true;
            }
        }
        if (!cbm_pipeline_qn_class_method_tail_eq(cand->qualified_name, callee_tail)) {
            continue;
        }
        if (match && match->id != cand->id) {
            tail_ambiguous = true;
            continue;
        }
        match = cand;
    }
    if (match) {
        return tail_ambiguous ? NULL : match;
    }
    if (!allow_unique_callable_fallback) {
        return NULL;
    }
    return callable_ambiguous ? NULL : unique_callable;
}

#endif /* CBM_PIPELINE_LSP_RESOLVE_H */
