"""What the base engine's schema records, in words: the vocabulary the question catalog is built from.

Measured from 15 real indexes (qual-kubernetes, qual-flask, qual-tokio and 12 corpus repositories)
on 2026-12-10: 27 node labels, 37 edge types. Each edge type below carries the kinds it joins as
recorded (most frequent source and target labels) and one phrase per direction. Each property
carries its value type and a noun phrase. Nothing here is a rule about questions; `catalog.py`
composes questions from it, and the census in `census.py` checks it against a live database.
"""

# Kinds a person asks about, and the base labels behind each one.
KINDS = {
    "function": ["Function", "Method"],
    "method": ["Method"],
    "class": ["Class", "Struct", "Interface", "Enum", "Type"],
    "interface": ["Interface"],
    "struct": ["Struct"],
    "enum": ["Enum"],
    "field": ["Field"],
    "variable": ["Variable"],
    "macro": ["Macro"],
    "module": ["Module"],
    "file": ["File"],
    "folder": ["Folder"],
    "route": ["Route"],
    "envvar": ["EnvVar"],
    "package": ["Package"],
    "resource": ["Resource"],
    "process": ["Process"],
    "channel": ["Channel"],
    "image": ["Image"],
    "section": ["Section"],
    "decorator": ["Decorator", "Function"],
}

# Plural nouns, for listing and counting questions.
PLURAL = {
    "function": "functions", "method": "methods", "class": "classes and types", "interface": "interfaces",
    "struct": "structs", "enum": "enums", "field": "fields", "variable": "variables and constants",
    "macro": "macros", "module": "modules", "file": "files", "folder": "folders", "route": "HTTP routes",
    "envvar": "environment variables", "package": "external packages", "resource": "infrastructure resources",
    "process": "processes spawned", "channel": "message channels", "image": "container images",
    "section": "documentation sections", "decorator": "decorators",
}

# type: (source kinds, target kinds, forward phrase "what does {x} ...", reverse phrase "what ... {x}",
#        whether every edge is a recorded fact or some are name-matched guesses)
EDGES = {
    "CALLS": (["function"], ["function", "class", "field"], "call", "calls", "mixed"),
    "USAGE": (["function"], ["class", "field", "variable", "function"], "use or reference", "uses or references", "fact"),
    "DEFINES": (["file"], ["function", "class", "field", "variable", "section", "macro"], "define", "defines", "fact"),
    "DEFINES_METHOD": (["class"], ["method"], "have as its methods", "has as a method", "fact"),
    "TESTS": (["function"], ["function", "class", "field"], "test", "tests", "fact"),
    "TESTS_FILE": (["file"], ["file"], "test (which source files)", "is the test file for", "fact"),
    "IMPLEMENTS": (["class"], ["interface", "class"], "implement", "implements", "fact"),
    "INHERITS": (["class"], ["class"], "inherit from", "inherits from", "fact"),
    "OVERRIDE": (["function"], ["method"], "override", "overrides", "fact"),
    "WRITES": (["function"], ["field", "variable"], "write or assign to", "writes or assigns", "fact"),
    "IMPORTS": (["file"], ["module", "file", "function", "class", "folder"], "import", "imports", "fact"),
    "SIMILAR_TO": (["function"], ["function"], "look nearly identical to", "is nearly identical to", "fact"),
    "SEMANTICALLY_RELATED": (["function"], ["function"], "relate to in meaning", "is related in meaning to", "fact"),
    "CONTAINS_FILE": (["folder"], ["file"], "contain (files)", "contains the file", "fact"),
    "CONTAINS_FOLDER": (["folder"], ["folder"], "contain (subfolders)", "contains the folder", "fact"),
    "DECORATES": (["function"], ["decorator"], "have as decorators", "decorates", "fact"),
    "MENTIONS": (["section"], ["file", "class", "function"], "mention", "mentions", "fact"),
    "CALL_REFERENCE": (["function"], ["function"], "pass as a callback or reference", "passes as a callback", "fact"),
    "FILE_CHANGES_WITH": (["file"], ["file"], "usually change together with", "usually changes together with", "fact"),
    "REFERENCES_FILE": (["file"], ["file"], "refer to by path", "refers to by path", "fact"),
    "DEPENDS_ON": (["file", "module", "resource"], ["package", "image", "resource"], "depend on", "depends on", "fact"),
    "HANDLES": (["function"], ["route"], "handle (which routes)", "handles the route", "fact"),
    "CONFIGURES": (["function", "resource", "module"], ["envvar", "function"], "read or configure (which settings)", "reads or configures", "fact"),
    "HTTP_CALLS": (["function", "module", "file"], ["route"], "send HTTP requests to", "sends HTTP requests to", "fact"),
    "GRPC_CALLS": (["function", "file"], ["route"], "make gRPC calls to", "makes gRPC calls to", "fact"),
    "ASYNC_CALLS": (["function"], ["route"], "send async messages to", "sends async messages to", "fact"),
    "SPAWNS": (["function", "module"], ["process", "module"], "spawn or start (which processes)", "spawns or starts", "fact"),
    "THROWS": (["function", "file"], ["class", "field"], "raise or throw", "raises or throws", "fact"),
    "RAISES": (["function", "file"], ["class"], "raise", "raises", "fact"),
    "DEPLOYS": (["function", "module"], ["file"], "deploy", "deploys", "fact"),
    "EMITS": (["file"], ["channel"], "publish or emit on", "publishes on", "fact"),
    "LISTENS_ON": (["file"], ["channel"], "listen or subscribe on", "listens on", "fact"),
    "INFRA_MAPS": (["resource", "route"], ["resource"], "map to in infrastructure", "maps to", "fact"),
    "CONNECTS_TO": (["resource"], ["resource"], "connect to", "connects to", "fact"),
    "DATA_FLOWS": (["function"], ["function", "field"], "pass data to", "passes data to", "fact"),
}

# key: (kinds that carry it, value type, noun phrase)
PROPS = {
    "signature": (["function", "macro"], "text", "signature"),
    "return_type": (["function", "field"], "text", "return type"),
    "param_names": (["function"], "list", "parameter names"),
    "param_types": (["function"], "list", "parameter types"),
    "param_count": (["function"], "num", "number of parameters"),
    "docstring": (["function", "class", "field", "variable", "module", "file", "macro"], "text", "documentation comment"),
    "decorators": (["function", "class", "field"], "list", "decorators or attributes"),
    "base_classes": (["class"], "list", "base classes"),
    "parent_class": (["method", "field"], "text", "owning class"),
    "complexity": (["function", "class"], "num", "cyclomatic complexity"),
    "cognitive": (["function"], "num", "cognitive complexity"),
    "lines": (["function", "class", "field", "variable", "section"], "num", "length in lines"),
    "loop_count": (["function"], "num", "number of loops"),
    "loop_depth": (["function"], "num", "loop nesting depth"),
    "transitive_loop_depth": (["function"], "num", "loop depth including callees"),
    "importance": (["function", "class"], "num", "importance score"),
    "is_test": (["function", "class", "file"], "bool", "a test"),
    "is_exported": (["function", "class", "field", "variable"], "bool", "exported or public"),
    "is_entry_point": (["function"], "bool", "an entry point"),
    "recursive": (["function"], "bool", "recursive"),
    "self_recursive": (["function"], "bool", "directly self-recursive"),
    "unguarded_recursion": (["function"], "bool", "recursive without a guard"),
    "alloc_in_loop": (["function"], "bool", "allocating inside a loop"),
    "linear_scan_in_loop": (["function"], "bool", "scanning linearly inside a loop"),
    "recursion_in_loop": (["function"], "bool", "recursing inside a loop"),
    "extension": (["file"], "text", "file extension"),
    "change_count": (["file"], "num", "number of commits that changed it"),
    "last_modified": (["file"], "text", "last modification time"),
    "method": (["route"], "text", "HTTP method"),
    "path": (["route"], "text", "URL path"),
    "env_key": (["envvar"], "text", "variable name"),
    "program": (["process"], "text", "program started"),
    "transport": (["channel"], "text", "transport"),
    "kind": (["resource"], "text", "resource kind"),
    "namespace": (["resource"], "text", "namespace"),
}

# Facts every node carries in its own columns.
COLUMNS = {
    "location": "where it is defined (file and line span)",
    "label": "what kind of thing it is",
    "qualified_name": "its fully qualified name",
    "span_lines": "how many lines it spans",
}

# Relations that mean the same read either way: a question about them reads both directions.
SYMMETRIC = {"FILE_CHANGES_WITH", "SIMILAR_TO", "SEMANTICALLY_RELATED"}

# Edge types the base records for one fact an asker cannot tell apart (flask has both RAISES and
# THROWS for raised exceptions): the key has no questions of its own; the value's questions read both.
SAME = {"RAISES": "THROWS"}
