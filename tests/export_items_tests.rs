//! Export of chosen entries (IW-17): `export_{pdf,csv,json,xml,cxf}_items`.
//!
//! Each format lists exactly the chosen entries and their fields, nothing
//! else; unknown, deleted and folder ids and an empty choice are refused.

use std::collections::BTreeSet;

use iwcore::{Wallet, WalletError};
use serde_json::Value;
use tempfile::TempDir;

const PW: &str = "wallet-pass-1";

struct Vault {
    _t: TempDir,
    w: Wallet,
    folder: String,
    /// In `folder`, chosen.
    a: String,
    /// In `folder`, not chosen.
    b: String,
    /// Top level, chosen.
    c: String,
    /// Deleted.
    d: String,
}

/// Folder "Banking" with entries A and B, entry C at the top level, and a
/// deleted entry D. Each entry carries a password unique to it.
fn vault() -> Vault {
    let t = TempDir::new().unwrap();
    let mut w = Wallet::create(&t.path().join("w"), PW, "en").unwrap();
    if !w.is_unlocked() {
        w.unlock(PW).unwrap();
    }
    let folder = w.add_item("Banking", "folder", true, None).unwrap();
    let a = w.add_item("Alpha Bank", "bank", false, Some(&folder)).unwrap();
    w.add_field(&a, "MAIL", "alpha@example.com", None).unwrap();
    w.add_field(&a, "PASS", "pw-alpha", None).unwrap();
    let b = w.add_item("Beta Bank", "bank", false, Some(&folder)).unwrap();
    w.add_field(&b, "PASS", "pw-beta", None).unwrap();
    let c = w.add_item("Charlie Mail", "mail", false, None).unwrap();
    w.add_field(&c, "PASS", "pw-charlie", None).unwrap();
    let d = w.add_item("Delta Old", "document", false, None).unwrap();
    w.add_field(&d, "PASS", "pw-delta", None).unwrap();
    w.delete_item(&d).unwrap();
    Vault { _t: t, w, folder, a, b, c, d }
}

fn set<I: IntoIterator<Item = S>, S: Into<String>>(ids: I) -> BTreeSet<String> {
    ids.into_iter().map(Into::into).collect()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

/// Secrets of the entries that were not chosen.
fn assert_no_other_secrets(out: &str) {
    for s in ["pw-beta", "pw-delta"] {
        assert!(!out.contains(s), "{s} leaked into a chosen-items export");
    }
}

#[test]
fn json_lists_exactly_the_chosen_entries_and_their_fields() {
    let mut v = vault();
    let out = text(&v.w.export_json_items(&[v.a.clone(), v.c.clone()]).unwrap());
    let doc: Value = serde_json::from_str(&out).unwrap();
    let items: BTreeSet<String> =
        doc["items"].as_array().unwrap().iter().map(|i| i["item_id"].as_str().unwrap().to_string()).collect();
    assert_eq!(items, set([&v.a, &v.c]));
    let field_owners: BTreeSet<String> =
        doc["fields"].as_array().unwrap().iter().map(|f| f["item_id"].as_str().unwrap().to_string()).collect();
    assert_eq!(field_owners, set([&v.a, &v.c]));
    assert_eq!(doc["fields"].as_array().unwrap().len(), 3);
    for s in ["alpha@example.com", "pw-alpha", "pw-charlie"] {
        assert!(out.contains(s), "{s} missing");
    }
    assert!(!out.contains("Banking"), "the folder is not listed");
    assert_no_other_secrets(&out);
}

#[test]
fn xml_lists_exactly_the_chosen_entries() {
    let mut v = vault();
    let out = text(&v.w.export_xml_items(&[v.a.clone(), v.c.clone()]).unwrap());
    let ids: BTreeSet<String> = out
        .lines()
        .filter_map(|l| l.trim_start().strip_prefix("<item id=\""))
        .map(|rest| rest.split('"').next().unwrap().to_string())
        .collect();
    assert_eq!(ids, set([&v.a, &v.c]));
    assert!(out.contains("pw-alpha") && out.contains("pw-charlie"));
    assert_no_other_secrets(&out);
}

#[test]
fn csv_lists_exactly_the_chosen_entries_with_their_folder_path() {
    let mut v = vault();
    let out = text(&v.w.export_csv_items(&[v.a.clone(), v.c.clone()]).unwrap());
    let rows: Vec<&str> = out.lines().skip(1).collect();
    let ids: BTreeSet<String> = rows.iter().map(|r| r.split(',').next().unwrap().to_string()).collect();
    assert_eq!(ids, set([&v.a, &v.c]));
    // A has two fields, C one; no folder row.
    assert_eq!(rows.len(), 3);
    let alpha = rows.iter().find(|r| r.starts_with(v.a.as_str())).unwrap();
    assert_eq!(alpha.split(',').nth(2), Some("Banking"), "path still names the folder");
    assert!(rows.iter().all(|r| r.split(',').nth(3) == Some("false")));
    assert_no_other_secrets(&out);
}

#[test]
fn pdf_of_chosen_entries_is_a_pdf_and_differs_from_the_full_export() {
    let mut v = vault();
    let one = v.w.export_pdf_items(std::slice::from_ref(&v.c)).unwrap();
    assert_eq!(&one[..4], b"%PDF");
    let all = v.w.export_pdf().unwrap();
    assert!(one.len() < all.len(), "one card is smaller than three");
}

#[test]
fn cxf_lists_exactly_the_chosen_entries_without_collections() {
    let mut v = vault();
    let doc = v.w.export_cxf_items(&[v.a.clone(), v.c.clone()]).unwrap();
    let out: Value = serde_json::from_str(&doc).unwrap();
    let acc = &out["accounts"][0];
    let titles: BTreeSet<String> =
        acc["items"].as_array().unwrap().iter().map(|i| i["title"].as_str().unwrap().to_string()).collect();
    assert_eq!(titles, set(["Alpha Bank", "Charlie Mail"]));
    assert_eq!(acc["collections"].as_array().map(Vec::len).unwrap_or(0), 0);
    assert!(doc.contains("pw-alpha") && doc.contains("pw-charlie"));
    assert_no_other_secrets(&doc);
}

#[test]
fn a_repeated_id_is_exported_once() {
    let mut v = vault();
    let out = text(&v.w.export_json_items(&[v.c.clone(), v.c.clone()]).unwrap());
    let doc: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(doc["items"].as_array().unwrap().len(), 1);
    let cxf: Value = serde_json::from_str(&v.w.export_cxf_items(&[v.c.clone(), v.c.clone()]).unwrap()).unwrap();
    assert_eq!(cxf["accounts"][0]["items"].as_array().unwrap().len(), 1);
}

/// Every format, with the same choice.
fn each_format(w: &mut Wallet, ids: &[String]) -> Vec<(&'static str, Result<(), WalletError>)> {
    vec![
        ("pdf", w.export_pdf_items(ids).map(drop)),
        ("csv", w.export_csv_items(ids).map(drop)),
        ("json", w.export_json_items(ids).map(drop)),
        ("xml", w.export_xml_items(ids).map(drop)),
        ("cxf", w.export_cxf_items(ids).map(drop)),
    ]
}

#[test]
fn unknown_ids_are_refused_in_every_format() {
    let mut v = vault();
    for (format, r) in each_format(&mut v.w, &[v.a.clone(), "no-such-id".into()]) {
        assert!(matches!(r, Err(WalletError::ItemNotFound(ref id)) if id == "no-such-id"), "{format}: {r:?}");
    }
}

#[test]
fn deleted_entries_are_refused_in_every_format() {
    let mut v = vault();
    let d = v.d.clone();
    for (format, r) in each_format(&mut v.w, std::slice::from_ref(&d)) {
        assert!(matches!(r, Err(WalletError::ItemNotFound(ref id)) if *id == d), "{format}: {r:?}");
    }
}

#[test]
fn folders_and_the_root_are_refused_in_every_format() {
    let mut v = vault();
    for id in [v.folder.clone(), iwcore::ROOT_ID.to_string()] {
        for (format, r) in each_format(&mut v.w, std::slice::from_ref(&id)) {
            assert!(matches!(r, Err(WalletError::InvalidInput(_))), "{format} {id}: {r:?}");
        }
    }
}

#[test]
fn an_empty_choice_is_refused_in_every_format() {
    let mut v = vault();
    for (format, r) in each_format(&mut v.w, &[]) {
        assert!(matches!(r, Err(WalletError::InvalidInput(_))), "{format}: {r:?}");
    }
}

#[test]
fn a_locked_wallet_exports_nothing() {
    let mut v = vault();
    let ids = vec![v.c.clone()];
    v.w.lock();
    for (format, r) in each_format(&mut v.w, &ids) {
        assert!(r.is_err(), "{format}");
    }
}

#[test]
fn the_whole_vault_exports_are_unchanged() {
    let mut v = vault();
    let json: Value = serde_json::from_str(&text(&v.w.export_json().unwrap())).unwrap();
    let ids: BTreeSet<String> =
        json["items"].as_array().unwrap().iter().map(|i| i["item_id"].as_str().unwrap().to_string()).collect();
    for id in [&v.folder, &v.a, &v.b, &v.c] {
        assert!(ids.contains(id.as_str()));
    }
    let csv = text(&v.w.export_csv().unwrap());
    assert!(csv.contains("pw-beta"));
}
