use std::os::unix::fs::PermissionsExt;

use super::*;

struct Place(PathBuf);

impl Place {
    fn new(name: &str) -> Place {
        let dir = std::env::temp_dir().join(format!("bb-spool-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Place(dir)
    }

    fn file(&self) -> PathBuf {
        self.0.join("refusals.jsonl")
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn refusal(label: &str, ts: usize) -> Value {
    json!({"kind": "sandbox_refusal", "refused": label, "ts": ts})
}

fn times(events: &[Value], label: &str) -> Vec<u64> {
    events.iter().filter(|e| e["kind"] == "sandbox_refusal" && e["refused"] == label).map(|e| e["ts"].as_u64().unwrap()).collect()
}

fn dropped(spool: &Spool, label: &str) -> u64 {
    spool.events.iter().filter(|e| e["kind"] == DROPPED && e["refused"] == label).map(|e| e["count"].as_u64().unwrap()).sum()
}

#[test]
fn what_was_not_taken_is_there_after_a_restart_oldest_first_and_owner_only() {
    let place = Place::new("restart");
    let mut spool = Spool::open(&place.file());
    assert!(spool.is_empty());
    spool.add(vec![refusal("internet", 1), refusal("keychain", 2)]);
    spool.add(vec![refusal("internet", 3)]);
    assert_eq!(std::fs::metadata(place.file()).unwrap().permissions().mode() & 0o777, 0o600);
    let mut spool = Spool::open(&place.file());
    assert_eq!(spool.oldest(2), [refusal("internet", 1), refusal("keychain", 2)]);
    assert_eq!(spool.len(), 3, "handing them out forgets nothing");
    spool.taken(2);
    assert_eq!(Spool::open(&place.file()).oldest(9), [refusal("internet", 3)]);
}

#[test]
fn a_flood_of_one_kind_drops_only_that_kind_and_says_how_many() {
    let place = Place::new("flood");
    let mut spool = Spool::open(&place.file());
    spool.add(vec![refusal("keychain", 1), json!({"kind": "denied", "path": "/v/a", "ts": 2})]);
    let flood = MAX_EVENTS * 2;
    for start in (0..flood).step_by(50) {
        spool.add((start..start + 50).map(|n| refusal("internet", 10 + n)).collect());
        assert!(spool.len() <= MAX_EVENTS && spool.bytes <= MAX_BYTES);
    }
    let spool = Spool::open(&place.file());
    assert_eq!(times(&spool.events, "keychain"), [1]);
    assert!(spool.events.iter().any(|e| e["path"] == "/v/a"));
    let kept = times(&spool.events, "internet");
    assert_eq!(kept.len() as u64 + dropped(&spool, "internet"), flood as u64, "each one is kept or counted");
    assert_eq!(*kept.last().unwrap(), 9 + flood as u64, "the newest are the ones kept");
    assert!(kept.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!((dropped(&spool, "keychain"), dropped(&spool, PROTECTED)), (0, 0));
}

#[test]
fn long_paths_are_bounded_by_size() {
    let place = Place::new("size");
    let mut spool = Spool::open(&place.file());
    let long = "x".repeat(1000);
    spool.add((0..1500).map(|n| json!({"kind": "denied", "path": format!("/{long}"), "ts": n})).collect());
    let on_disk = std::fs::metadata(place.file()).unwrap().len() as usize;
    assert!(on_disk <= MAX_BYTES && on_disk == spool.bytes, "{on_disk} {}", spool.bytes);
    assert_eq!(spool.len() as u64 - 1 + dropped(&spool, PROTECTED), 1500);
}

#[test]
fn counts_of_one_kind_and_label_wait_as_one_event_and_are_never_cut() {
    let place = Place::new("counts");
    let held = |label: &str, count: u64, ts: u64| json!({"kind": "sandbox_refusal_held", "refused": label, "count": count, "ts": ts});
    let mut spool = Spool::open(&place.file());
    spool.add(vec![held("internet", 5, 1), json!({"kind": "sandbox_refusals_gap", "since": 1, "ts": 4, "agents": "none"})]);
    spool.add(vec![held("internet", 7, 2), held("keychain", 1, 3)]);
    spool.add((0..MAX_EVENTS + 1).map(|n| refusal("internet", n)).collect());
    let spool = Spool::open(&place.file());
    assert!(spool.events.contains(&held("internet", 12, 2)) && spool.events.contains(&held("keychain", 1, 3)));
    assert!(spool.events.iter().any(|e| e["kind"] == "sandbox_refusals_gap"));
}

#[test]
fn a_damaged_line_is_counted_and_the_rest_is_kept() {
    let place = Place::new("damaged");
    std::fs::write(place.file(), format!("{}\n{{\"kind\": \"sandb\n{}\n", refusal("internet", 1), refusal("internet", 2))).unwrap();
    let spool = Spool::open(&place.file());
    assert_eq!(times(&spool.events, "internet"), [1, 2]);
    assert_eq!(dropped(&spool, UNREADABLE), 1);
    assert_eq!(dropped(&Spool::open(&place.file()), UNREADABLE), 1, "counted once, not at every start");
}

#[test]
fn a_link_in_the_files_place_is_never_read_or_written_through() {
    let place = Place::new("link");
    let target = place.0.join("elsewhere");
    std::fs::write(&target, b"theirs").unwrap();
    std::os::unix::fs::symlink(&target, place.file()).unwrap();
    let mut spool = Spool::open(&place.file());
    assert_eq!(dropped(&spool, UNREADABLE), 1);
    spool.add(vec![refusal("internet", 1)]);
    assert_eq!(std::fs::read(&target).unwrap(), b"theirs");
    assert_eq!(times(&Spool::open(&place.file()).events, "internet"), [1]);
}

#[test]
fn a_disk_that_can_not_be_written_costs_nothing_in_memory_and_is_written_when_it_can() {
    let place = Place::new("disk");
    let folder = place.0.join("later");
    let mut spool = Spool::open(&folder.join("refusals.jsonl"));
    spool.add(vec![refusal("internet", 1)]);
    assert_eq!(spool.len(), 1);
    std::fs::create_dir(&folder).unwrap();
    spool.add(vec![refusal("internet", 2)]);
    assert_eq!(times(&Spool::open(&folder.join("refusals.jsonl")).events, "internet"), [1, 2]);
}

#[test]
fn what_the_plugin_refuses_for_good_is_counted_and_what_it_does_not_read_is_named() {
    let place = Place::new("refused");
    let mut spool = Spool::open(&place.file());
    spool.add(vec![refusal("internet", 1), refusal("keychain", 2), json!({"kind": "denied", "path": "/p", "ts": 3})]);
    spool.refused(1);
    assert_eq!((times(&spool.events, "internet").len(), dropped(&spool, "internet")), (0, 1));
    let gone = spool.retain(|event| event["kind"] != "sandbox_refusal");
    assert_eq!(gone, BTreeMap::from([("sandbox_refusal".to_string(), 1)]));
    assert_eq!(Spool::open(&place.file()).len(), 2);
}
