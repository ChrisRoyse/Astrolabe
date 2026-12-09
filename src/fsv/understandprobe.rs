//! Probe: the reading of a request (#1182). Input that needed no reading gets no `as` line; an
//! interpreted input gets one, with an id; the reading run back through `mean` gives the same id
//! and the same receipts; unused words are named; a correction is kept in the notes file (read
//! back here through SQLite, not through the server) and decides the same input in a new
//! session; and the boundaries refuse with a typed status.

use super::{check, record, run_self, status_of, Scratch, Server};
use crate::base::child;
use crate::fail::{io, Fail, Res};
use crate::paths;
use serde_json::{json, Value};

const APP: &str = "class VolumeManager:\n    \"\"\"Keeps volumes mounted.\"\"\"\n\n    def mount(self, name):\n        return name\n\n\ndef volume_manager():\n    return VolumeManager()\n\n\ndef route(rule):\n    return rule\n\n\ndef handler(x):\n    return route(x)\n\n\nclass Disk(VolumeManager):\n    pass\n\n\ndef tidy():\n    return 0\n";
const MORE: &str = "def tidy():\n    return 1\n";
const README: &str = "# Disk\n\nNotes on disks.\n";
const TESTS: &str = "def route():\n    return 1\n\n\ndef test_handler():\n    assert True\n";

fn line<'a>(pk: &'a str, prefix: &str) -> Option<&'a str> {
    pk.lines().find(|l| l.starts_with(prefix))
}

/// Receipts of the item lines, in order (`r:` tokens outside the `as`, `alt` and `kept` lines).
fn receipts(pk: &str) -> Vec<String> {
    pk.lines()
        .skip(1)
        .filter(|l| !l.starts_with("as  ") && !l.starts_with("alt  ") && !l.starts_with("kept  ") && !l.starts_with("next  "))
        .flat_map(|l| l.split_whitespace().filter(|w| w.starts_with("r:") && w.len() > 2).map(str::to_string).collect::<Vec<_>>())
        .collect()
}

fn uid_of(pk: &str) -> String {
    line(pk, "as  ").and_then(|l| l.rsplit(" · ").next()).unwrap_or("").to_string()
}

fn plan_of(pk: &str) -> String {
    line(pk, "as  ").and_then(|l| l.strip_prefix("as  locate ")).and_then(|l| l.split(" · ").next()).unwrap_or("").to_string()
}

fn tok_of(pk: &str) -> usize {
    pk.lines().next().and_then(|h| h.split(" · ").find(|x| x.ends_with(" tok"))).and_then(|x| x.trim_end_matches(" tok").parse().ok()).unwrap_or(usize::MAX)
}

pub fn run() -> Res<Value> {
    let scratch = Scratch::new("understand")?;
    scratch.write("repo/app.py", APP)?;
    scratch.write("repo/tests/test_app.py", TESTS)?;
    scratch.write("repo/README.md", README)?;
    scratch.write("repo/more.py", MORE)?;
    let repo = scratch.dir.join("repo").to_string_lossy().to_string();
    let name = format!("fsv-understand-{}", std::process::id());
    let (code, _, err) = run_self(&["index", &repo, "--name", &name], &[])?;
    if code != 0 {
        return Err(Fail::new("probe_index_failed", format!("index exited {code}: {err}"), "run `astrolabe fsv guard`"));
    }
    let notes_file = paths::root()?.join("side").join(format!("{name}.notes.db"));
    let (mut checks, mut audits, mut cost) = (Vec::new(), Vec::new(), Vec::new());
    let pj = |extra: Value| -> Value {
        let mut v = extra;
        v["project"] = json!(name);
        v
    };

    // 1. Input that needed no reading costs nothing; interpreted input says how it was read.
    let mut s = Server::start(None)?;
    let unique = s.call("explain", pj(json!({"atom": "handler", "detail": 0})))?;
    let rcpt = receipts(&unique).first().cloned().unwrap_or_default();
    let by_rcpt = s.call("explain", pj(json!({"atom": rcpt, "detail": 0})))?;
    let exact_name = s.call("locate", pj(json!({"text": "handler"})))?;
    checks.push(check("a receipt, a unique name and a name found as written get no `as` line", !rcpt.is_empty() && line(&unique, "as  ").is_none() && line(&by_rcpt, "as  ").is_none() && line(&exact_name, "as  ").is_none(), json!([unique.lines().next(), by_rcpt.lines().next(), exact_name.lines().nth(1)]), json!("no as line in any")));
    // What a name's lookup leaves out is said: atoms past the limit, test atoms set aside.
    let cut = s.call("locate", pj(json!({"text": "tidy", "limit": 1})))?;
    let room = s.call("locate", pj(json!({"text": "tidy", "limit": 10})))?;
    let tests = s.call("locate", pj(json!({"text": "route"})))?;
    checks.push(check("a name's lookup says what it left out (past the limit, tests set aside), and nothing when it left nothing out", cut.contains("left out 1 more named `tidy`: 1 past the first 1 found") && !room.contains("more named") && receipts(&room).len() == 2 && tests.contains("left out 1 more named `route`: 1 test atom set aside") && receipts(&tests).len() == 1, json!([line(&cut, "left out"), room.lines().next(), line(&tests, "left out")]), json!(["left out 1 more named `tidy`: 1 past the first 1 found", "2 items, no line", "left out 1 more named `route`: 1 test atom set aside"])));
    let vm = s.call("locate", pj(json!({"text": "volume manager"})))?;
    let (vm_uid, vm_plan) = (uid_of(&vm), plan_of(&vm));
    audits.push(json!({"step": "a name written as two words", "action": "locate `volume manager`", "after": vm}));
    checks.push(check("words joined into a name are read as names, said to be a choice, with the word reading offered", vm_plan.contains("name=") && line(&vm, "as  ").is_some_and(|l| l.contains("chosen")) && vm_uid.len() == 10 && line(&vm, "alt  locate mean=\"words=volume manager\"").is_some(), json!([line(&vm, "as  "), line(&vm, "alt  ")]), json!("as locate name=... · chosen · u:<8 hex>; alt locate mean=\"words=volume manager\"")));
    cost.push(vm.clone());

    // 2. Round trip: the reading copied back as `mean` gives the same id and the same receipts.
    let back = s.call("locate", pj(json!({"text": "volume manager", "mean": vm_plan})))?;
    checks.push(check("the `as` reading run back as `mean` gives the same id and the same receipts", uid_of(&back) == vm_uid && receipts(&back) == receipts(&vm) && !receipts(&vm).is_empty(), json!([uid_of(&back), receipts(&back)]), json!([vm_uid, receipts(&vm)])));
    let alt = s.call("locate", pj(json!({"text": "volume manager", "mean": "words=volume manager"})))?;
    checks.push(check("the `alt` reading runs as offered and says so", plan_of(&alt) == "words=volume manager" && uid_of(&alt) == crate::understand::uid("locate", "words=volume manager"), json!(line(&alt, "as  ")), json!("as locate words=volume manager")));

    // 3. Word accounting.
    let part = s.call("locate", pj(json!({"text": "volume manager zzqxv"})))?;
    checks.push(check("a word no answer used is named, with the reason", line(&part, "as  ").is_some_and(|l| l.contains("partial: zzqxv (in no answer)")), json!(line(&part, "as  ")), json!("partial: zzqxv (in no answer)")));
    cost.push(part.clone());
    // Frames with a drive letter (`C:/…:17:9`, `C:\…:17`): the drive is part of the path.
    let fwd = s.call("locate", pj(json!({"text": format!("   at {}/app.py:17:9", repo.replace('\\', "/"))})))?;
    let back = s.call("locate", pj(json!({"text": format!("\t{}\\app.py:17 +0x1d", repo.replace('/', "\\"))})))?;
    let handler_rcpt = receipts(&unique).first().cloned().unwrap_or_default();
    checks.push(check("a frame whose path starts with a drive letter is read as a frame", [&fwd, &back].iter().all(|pk| line(pk, "as  locate frame=app.py:17").is_some() && receipts(pk).first() == Some(&handler_rcpt)), json!([line(&fwd, "as  "), receipts(&fwd).first(), line(&back, "as  "), receipts(&back).first()]), json!(["as locate frame=app.py:17 ...", handler_rcpt])));
    let some = s.call("locate", pj(json!({"text": "mounted notes"})))?;
    checks.push(check("answers holding only some of the words are said to be a choice", line(&some, "as  locate any=").is_some_and(|l| l.contains("chosen: no answer holds every word")) && status_of(&some) == "candidate", json!([some.lines().next(), line(&some, "as  ")]), json!("candidate; as locate any=... · chosen: no answer holds every word")));
    let as_json = s.call("locate", pj(json!({"text": "volume manager", "format": "json"})))?;
    let parsed: Value = serde_json::from_str(&as_json).unwrap_or(Value::Null);
    checks.push(check("the JSON form carries the reading and the alternates", parsed["as"].as_str().is_some_and(|a| a.starts_with("locate name=")) && parsed["alt"].as_array().is_some_and(|a| a.len() == 1), json!([parsed["as"], parsed["alt"]]), json!("as: locate name=..., alt: one entry")));

    // 4. A correction is kept, read back from the notes file, and decides the same text next time.
    let fixed = s.call("locate", pj(json!({"text": "volume manager", "mean": "name=VolumeManager", "corrects": vm_uid})))?;
    let route = s.call("explain", pj(json!({"atom": "route", "detail": 0})))?;
    let route_alt: String = line(&route, "alt  explain atom=").and_then(|l| l.split_whitespace().nth(2)).and_then(|w| w.strip_prefix("atom=")).unwrap_or("").to_string();
    let route_fix = s.call("explain", pj(json!({"atom": route_alt, "detail": 0, "corrects": uid_of(&route)})))?;
    // A correction to an atom with another name: `Mount` (case differs) was meant as `handler`.
    let mount = s.call("explain", pj(json!({"atom": "Mount", "detail": 0})))?;
    let mount_fix = s.call("explain", pj(json!({"atom": rcpt, "detail": 0, "corrects": line(&mount, "as  ").and_then(|l| l.rsplit(" · ").next()).unwrap_or("")})))?;
    // `Type.method` whose type name is also a doc section: the type owns the method.
    let inherited = s.call("explain", pj(json!({"atom": "Disk.mount", "detail": 0})))?;
    s.stop();
    checks.push(check("`Type.method` whose type shares its name with a doc section answers from the type above", status_of(&inherited) == "exact" && inherited.contains("nearest type above it that defines one is VolumeManager") && line(&inherited, "as  ").is_some_and(|l| l.contains("defined on a type above")), json!(inherited.lines().take(3).collect::<Vec<_>>()), json!("exact; nearest type above ... VolumeManager; as ... defined on a type above")));
    let rows: Vec<(String, String, String)> = rusqlite::Connection::open(&notes_file)
        .and_then(|c| {
            let mut st = c.prepare("select kind, subject, body from notes where kind = 'misread' order by id")?;
            let r = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.filter_map(Result::ok).collect();
            Ok(r)
        })
        .unwrap_or_default();
    audits.push(json!({"step": "corrections", "before": {"locate": line(&vm, "as  "), "explain": route}, "action": "locate with mean and corrects; explain the set-aside atom with corrects", "after": {"locate": fixed, "explain": route_fix, "notes_rows": rows}}));
    checks.push(check("a test atom set aside for a name is said to be set aside, and offered", line(&route, "as  ").is_some_and(|l| l.contains("1 test atom set aside")) && !route_alt.is_empty(), json!([line(&route, "as  "), line(&route, "alt  ")]), json!("chosen: 1 test atom set aside; alt explain atom=r:...")));
    checks.push(check("the corrected call answers the reading meant and confirms it is kept", fixed.contains(&format!("kept  {vm_uid} was a misreading")) && receipts(&fixed).len() == 1 && route_fix.contains("was a misreading; `route` reads as"), json!([line(&fixed, "kept  "), receipts(&fixed), line(&route_fix, "kept  ")]), json!("kept ... was a misreading; one receipt")));
    checks.push(check("the corrections are rows in the notes file, read through SQLite", rows.len() == 3 && rows[0].1 == "locate:volume manager" && rows[0].2.starts_with(&format!("name=VolumeManager\nwas {vm_uid} ")) && rows[1].1 == "atom:route" && rows[2].1 == "atom:mount" && mount_fix.contains("`Mount` reads as"), json!(rows), json!("misread rows: locate:volume manager -> name=VolumeManager; atom:route; atom:mount")));
    let mut s2 = Server::start(None)?;
    let again = s2.call("locate", pj(json!({"text": "Volume  manager"})))?;
    let route2 = s2.call("explain", pj(json!({"atom": "route", "detail": 0})))?;
    let mount2 = s2.call("history", pj(json!({"atom": "Mount", "budget_tokens": 300})))?;
    let mount_exact = s2.call("explain", pj(json!({"atom": "mount", "detail": 0})))?;
    audits.push(json!({"step": "a pin to an atom with another name", "before": mount, "action": "explain the meant receipt with corrects", "after": {"kept": line(&mount_fix, "kept  "), "new_session_history": mount2, "exact_name": mount_exact}}));
    checks.push(check("a pin to an atom with another name decides it in a new session, in another tool", line(&mount2, "as  ").is_some_and(|l| l.contains("handler") && l.contains(" · pinned ") && !l.contains(" · chosen")) && receipts(&mount2).first() == Some(&rcpt), json!([line(&mount2, "as  "), receipts(&mount2).first()]), json!(["as history ...handler · pinned <day>", rcpt.clone()])));
    checks.push(check("the name as written still answers itself, unpinned", line(&mount_exact, "as  ").is_none() && mount_exact.contains("mount"), json!(mount_exact.lines().take(2).collect::<Vec<_>>()), json!("no as line; the mount method")));
    let over = s2.call("locate", pj(json!({"text": "volume manager", "mean": "words=volume manager"})))?;
    checks.push(check("a new session reads the same text the corrected way, and says it is pinned", line(&again, "as  ").is_some_and(|l| l.contains("name=VolumeManager") && l.contains("pinned")) && receipts(&again) == receipts(&fixed), json!([line(&again, "as  "), receipts(&again)]), json!(["as locate name=VolumeManager · pinned <day>", receipts(&fixed)])));
    checks.push(check("a new session resolves the corrected name to the atom meant", line(&route2, "as  ").is_some_and(|l| l.contains("pinned")) && receipts(&route2).first() == Some(&route_alt), json!([line(&route2, "as  "), receipts(&route2)]), json!(["pinned", route_alt])));
    checks.push(check("a kind the admission file does not admit says `unmeasured`; an admitted kind and a pin do not", line(&vm, "as  ").is_some_and(|l| l.ends_with(&format!(" · unmeasured · {vm_uid}"))) && !crate::understand::admitted("locate:name") && crate::understand::admitted("atom:tests set aside") && line(&route, "as  ").is_some_and(|l| !l.contains("unmeasured")) && line(&again, "as  ").is_some_and(|l| !l.contains("unmeasured")), json!([line(&vm, "as  "), line(&route, "as  "), line(&again, "as  ")]), json!("locate:name marked; tests set aside and pinned not")));
    checks.push(check("`mean` overrides a pin", line(&over, "as  ").is_some_and(|l| l.contains("words=volume manager") && !l.contains("pinned")), json!(line(&over, "as  ")), json!("as locate words=volume manager, not pinned")));

    // 5. Boundaries: each refuses or answers with a typed status, before and after named.
    let empty = s2.call("locate", pj(json!({"text": "volume manager", "mean": "  "})))?;
    let bad = s2.call("locate", pj(json!({"text": "volume manager", "mean": "colour=blue"})))?;
    let none = s2.call("locate", pj(json!({"text": "volume manager", "mean": "name=NoSuchThingAnywhere"})))?;
    let bad_id = s2.call("locate", pj(json!({"text": "handler", "corrects": "u:zz"})))?;
    let stranger = s2.call("locate", pj(json!({"text": "handler", "corrects": "u:00000000"})))?;
    let tight = s2.call("locate", pj(json!({"text": "volume manager zzqxv", "budget_tokens": 80})))?;
    // Budgets from refused upward: the ones with room for the head but no item show 0 items.
    let mut empties: Vec<String> = Vec::new();
    for b in (30..=120).step_by(5) {
        let pk = s2.call("locate", pj(json!({"text": "mounted volumes", "budget_tokens": b})))?;
        if pk.contains(" · 0 items · ") && status_of(&pk) != "error" {
            empties.push(format!("{b}: {}", pk.lines().next().unwrap_or("")));
        }
    }
    checks.push(check("with nothing shown, leads are not called exact", !empties.is_empty() && empties.iter().all(|h| h.contains("status candidate")), json!(empties), json!("at least one 0-item packet; every one candidate")));
    s2.stop();
    audits.push(json!({"step": "boundaries", "after": {"empty_mean": empty, "malformed_mean": bad, "mean_naming_nothing": none, "malformed_id": bad_id, "id_not_told": stranger, "tight_budget": tight}}));
    checks.push(check("an empty `mean` is refused", status_of(&empty) == "error" && empty.contains("code bad_args"), json!(empty.lines().next()), json!("status error · code bad_args")));
    checks.push(check("a `mean` that is not a reading is refused with the forms listed", status_of(&bad) == "error" && bad.contains("frame=<file>:<line>"), json!(bad.lines().take(3).collect::<Vec<_>>()), json!("status error, the reading forms in the fix line")));
    checks.push(check("a `mean` naming nothing is not_in_index, with the reading stated", status_of(&none) == "not_in_index" && line(&none, "as  locate name=NoSuchThingAnywhere").is_some(), json!(none.lines().take(2).collect::<Vec<_>>()), json!("not_in_index; as locate name=NoSuchThingAnywhere")));
    checks.push(check("a malformed reading id is refused", status_of(&bad_id) == "error" && bad_id.contains("code bad_args"), json!(bad_id.lines().next()), json!("status error · code bad_args")));
    checks.push(check("an id this session was never told is still kept, without a pin", stranger.contains("kept  u:00000000 marked as a misreading (no pin"), json!(line(&stranger, "kept  ")), json!("kept ... (no pin ...)")));
    checks.push(check("at a tight budget the `as` line is kept and the packet stays within it", line(&tight, "as  ").is_some() && tok_of(&tight) <= 80, json!([tight.lines().next(), line(&tight, "as  ")]), json!("as line present; tok <= 80")));

    // Cost of the lines: their share of each interpreted packet.
    let (mut lines_b, mut all_b) = (0usize, 0usize);
    for pk in cost.iter().chain([&fixed, &again]) {
        all_b += pk.len();
        lines_b += pk.lines().filter(|l| l.starts_with("as  ") || l.starts_with("alt  ") || l.starts_with("kept  ")).map(|l| l.len() + 1).sum::<usize>();
    }

    child::delete(&name)?;
    if notes_file.is_file() {
        std::fs::remove_file(&notes_file).map_err(|e| io("probe_io", "remove the probe's notes", e, "delete it by hand"))?;
    }
    checks.push(check("probe project and its notes are removed", !crate::base::project_names()?.contains(&name) && !notes_file.exists(), json!(true), json!(true)));
    Ok(record("understand", checks, json!({"audits": audits, "reading_lines_tokens": crate::packet::tokens(lines_b), "packet_tokens": crate::packet::tokens(all_b), "source": "packets from two server sessions; misread rows read from the notes file with SQLite"})))
}
