//! Multi-format export functionality (PDF, CSV, JSON, XML)
//!
//! Every export is the plaintext vault. It is returned in a buffer that is
//! wiped on drop; callers hand it to the user (share sheet, save dialog) and
//! must not keep or persist their own copy.
//!
//! `export_*_items` export chosen entries only: the same document, listing
//! exactly those entries and their fields. Folders above an entry are not
//! listed; PDF and CSV still show the entry's folder path.

use std::collections::HashSet;

use zeroize::Zeroizing;

use crate::error::{Result, WalletError};
use crate::{IWField, IWItem};
use super::wallet::Wallet;

impl Wallet {
    /// Export all wallet data as a PDF document.
    ///
    /// Returns the PDF file contents as bytes, wiped on drop.
    pub fn export_pdf(&mut self) -> Result<Zeroizing<Vec<u8>>> {
        self.ensure_unlocked()?;

        let items = self.get_items()?.to_vec();
        let fields = self.export_fields()?;

        crate::export::generate_pdf(&items, &fields).map(Zeroizing::new)
    }

    /// Export all wallet data as an RFC 4180 CSV document.
    ///
    /// Returns the CSV file contents as UTF-8 bytes, wiped on drop.
    pub fn export_csv(&mut self) -> Result<Zeroizing<Vec<u8>>> {
        self.ensure_unlocked()?;

        let items = self.get_items()?.to_vec();
        let fields = self.export_fields()?;

        crate::export::generate_csv(&items, &fields).map(Zeroizing::new)
    }

    /// Export all wallet data as a JSON document.
    ///
    /// Returns pretty-printed JSON as UTF-8 bytes, wiped on drop.
    pub fn export_json(&mut self) -> Result<Zeroizing<Vec<u8>>> {
        self.ensure_unlocked()?;

        let items = self.get_items()?.to_vec();
        let fields = self.export_fields()?;

        crate::export::generate_json(&items, &fields).map(Zeroizing::new)
    }

    /// Export all wallet data as an XML document.
    ///
    /// Returns the XML file contents as UTF-8 bytes, wiped on drop.
    pub fn export_xml(&mut self) -> Result<Zeroizing<Vec<u8>>> {
        self.ensure_unlocked()?;

        let items = self.get_items()?.to_vec();
        let fields = self.export_fields()?;

        crate::export::generate_xml(&items, &fields).map(Zeroizing::new)
    }

    /// Export the chosen entries as a PDF document. See [`Self::export_pdf`].
    ///
    /// Fails with `ItemNotFound` when an id is unknown or deleted, and with
    /// `InvalidInput` for a folder or an empty choice; nothing is exported then.
    pub fn export_pdf_items(&mut self, item_ids: &[String]) -> Result<Zeroizing<Vec<u8>>> {
        let (items, fields, only) = self.chosen_for_export(item_ids)?;
        crate::export::pdf_of(&items, &fields, Some(&only)).map(Zeroizing::new)
    }

    /// Export the chosen entries as CSV. See [`Self::export_csv`] and
    /// [`Self::export_pdf_items`] for the errors.
    pub fn export_csv_items(&mut self, item_ids: &[String]) -> Result<Zeroizing<Vec<u8>>> {
        let (items, fields, only) = self.chosen_for_export(item_ids)?;
        crate::export::csv_of(&items, &fields, Some(&only)).map(Zeroizing::new)
    }

    /// Export the chosen entries as JSON. See [`Self::export_json`] and
    /// [`Self::export_pdf_items`] for the errors.
    pub fn export_json_items(&mut self, item_ids: &[String]) -> Result<Zeroizing<Vec<u8>>> {
        let (items, fields, only) = self.chosen_for_export(item_ids)?;
        crate::export::json_of(&items, &fields, Some(&only)).map(Zeroizing::new)
    }

    /// Export the chosen entries as XML. See [`Self::export_xml`] and
    /// [`Self::export_pdf_items`] for the errors.
    pub fn export_xml_items(&mut self, item_ids: &[String]) -> Result<Zeroizing<Vec<u8>>> {
        let (items, fields, only) = self.chosen_for_export(item_ids)?;
        crate::export::xml_of(&items, &fields, Some(&only)).map(Zeroizing::new)
    }

    /// All items (folder paths need the folders), the chosen entries' fields
    /// only, and the checked choice.
    fn chosen_for_export(&mut self, item_ids: &[String]) -> Result<(Vec<IWItem>, Vec<IWField>, HashSet<String>)> {
        self.ensure_unlocked()?;
        let only = self.chosen_entries(item_ids)?;
        let items = self.get_items()?.to_vec();
        let mut fields: Vec<IWField> =
            self.get_fields()?.iter().filter(|f| only.contains(&f.item_id)).cloned().collect();
        show_passkeys(&mut fields);
        Ok((items, fields, only))
    }

    /// The chosen entries, checked against the vault: each id must be a live
    /// entry (not deleted, not a folder, not the root), and at least one is
    /// needed. A repeated id counts once.
    pub(crate) fn chosen_entries(&mut self, item_ids: &[String]) -> Result<HashSet<String>> {
        if item_ids.is_empty() {
            return Err(WalletError::InvalidInput("no entries chosen for export".into()));
        }
        let items = self.get_items()?;
        for id in item_ids {
            match items.iter().find(|i| &i.item_id == id) {
                Some(i) if i.deleted => return Err(WalletError::ItemNotFound(id.clone())),
                Some(i) if i.folder || i.is_root() => {
                    return Err(WalletError::InvalidInput(format!("{id} is a folder, not an entry")));
                }
                Some(_) => {}
                None => return Err(WalletError::ItemNotFound(id.clone())),
            }
        }
        Ok(item_ids.iter().cloned().collect())
    }

    /// Fields as exports show them: a passkey becomes one readable line,
    /// `Passkey · <site> · <user>`, never its key.
    fn export_fields(&mut self) -> Result<Vec<crate::IWField>> {
        let mut fields = self.get_fields()?.to_vec();
        show_passkeys(&mut fields);
        Ok(fields)
    }
}

fn show_passkeys(fields: &mut [IWField]) {
    for f in fields.iter_mut().filter(|f| f.field_type == crate::passkey::FIELD_PASSKEY) {
        f.value = crate::passkey::vault::display_text(&f.value);
    }
}

#[cfg(test)]
mod tests {
    use crate::Wallet;
    use crate::business::wallet::tests::create_test_wallet;
    use tempfile::TempDir;

    /// A wallet with a folder, a nested entry with two fields, and a top-level
    /// note whose value contains characters that must be escaped (`<`, `&`).
    fn populated() -> (Wallet, TempDir) {
        let (mut wallet, temp) = create_test_wallet();
        let folder = wallet.add_item("Banking", "folder", true, None).unwrap();
        let item = wallet.add_item("My Bank", "bank", false, Some(&folder)).unwrap();
        wallet.add_field(&item, "MAIL", "user@example.com", None).unwrap();
        wallet.add_field(&item, "PASS", "s3cr3t!", None).unwrap();
        let note = wallet.add_item("Note", "document", false, None).unwrap();
        wallet.add_field(&note, "NOTE", "a<b & c \"д\"", None).unwrap();
        (wallet, temp)
    }

    #[test]
    fn export_pdf_produces_pdf_bytes() {
        let (mut wallet, _t) = populated();
        let pdf = wallet.export_pdf().unwrap();
        assert!(pdf.len() > 100, "PDF should have real content");
        assert_eq!(&pdf[..4], b"%PDF", "should start with the PDF magic header");
    }

    #[test]
    fn export_csv_contains_values() {
        let (mut wallet, _t) = populated();
        let csv = String::from_utf8(wallet.export_csv().unwrap().to_vec()).unwrap();
        assert!(csv.contains("My Bank"));
        assert!(csv.contains("user@example.com"));
        assert!(csv.contains("s3cr3t!"));
    }

    #[test]
    fn export_json_is_valid_and_contains_values() {
        let (mut wallet, _t) = populated();
        let json = String::from_utf8(wallet.export_json().unwrap().to_vec()).unwrap();
        assert!(json.contains("user@example.com"));
        // Must be syntactically valid JSON.
        let _: serde_json::Value = serde_json::from_str(&json).unwrap();
    }

    #[test]
    fn export_xml_contains_values_and_escapes_specials() {
        let (mut wallet, _t) = populated();
        let xml = String::from_utf8(wallet.export_xml().unwrap().to_vec()).unwrap();
        assert!(xml.contains("user@example.com"));
        // The raw `<` and `&` from the note value must be entity-escaped.
        assert!(xml.contains("&lt;"));
        assert!(xml.contains("&amp;"));
        assert!(!xml.contains("a<b & c"), "raw specials must not appear unescaped");
    }

    #[test]
    fn exports_are_returned_in_wiping_buffers() {
        let (mut wallet, _t) = populated();
        let csv: zeroize::Zeroizing<Vec<u8>> = wallet.export_csv().unwrap();
        let json: zeroize::Zeroizing<Vec<u8>> = wallet.export_json().unwrap();
        let xml: zeroize::Zeroizing<Vec<u8>> = wallet.export_xml().unwrap();
        let pdf: zeroize::Zeroizing<Vec<u8>> = wallet.export_pdf().unwrap();
        for out in [&csv, &json, &xml, &pdf] {
            assert!(!out.is_empty());
        }
    }

    #[test]
    fn exports_require_unlock() {
        let (mut wallet, _t) = create_test_wallet();
        wallet.lock();
        assert!(wallet.export_pdf().is_err());
        assert!(wallet.export_csv().is_err());
        assert!(wallet.export_json().is_err());
        assert!(wallet.export_xml().is_err());
    }
}
