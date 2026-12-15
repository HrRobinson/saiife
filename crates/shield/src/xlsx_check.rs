//! A check of an xlsx workbook's parts before calamine reads them.
//!
//! calamine is lenient: it finds elements by their local name at any depth,
//! keeps the last of two values, skips or replaces some malformed content,
//! and looks some parts up by a fixed name. A spreadsheet program shows
//! something else then, or refuses the file. So this check knows only the
//! form the file format gives the parts that calamine takes cells from, and
//! refuses a workbook with anything else in those places:
//!
//! - one office document, with one part for every path and relationship id;
//! - the sheet list, with every sheet name once;
//! - shared strings and styles in the parts calamine reads;
//! - in a sheet one cell table of rows of cells, each with at most one `f`,
//!   `v` and `is`, in this order, and a value that calamine reads as a whole.
//!
//! What calamine does not read (drawings, extensions) may be there. The
//! parts are read as a stream with the zip and XML crates calamine uses, and
//! the caller compares the sheet names with the ones calamine found.

use crate::error::ShieldError;
use crate::source::{src_err, MAX_TABLES};
use quick_xml::escape::unescape;
use quick_xml::events::attributes::AttrError;
use quick_xml::events::{BytesStart, BytesText, Event};
use quick_xml::name::ResolveResult;
use quick_xml::NsReader;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufReader, Seek};
use zip::read::{ZipArchive, ZipFile, ZipReadOptions};

pub(crate) const MALFORMED: &str =
    "a cell is malformed; open the workbook in a spreadsheet program and save it again";

/// The last row a sheet can have.
const MAX_ROW: u64 = 1_048_576;

/// The namespaces of a workbook's parts (the second is the strict form).
const MAIN: &[&str] = &[
    "http://schemas.openxmlformats.org/spreadsheetml/2006/main",
    "http://purl.oclc.org/ooxml/spreadsheetml/main",
];
const PACKAGE: &[&str] = &["http://schemas.openxmlformats.org/package/2006/relationships"];

/// Why a part is refused. Carries no text of the file.
enum Bad {
    /// Not readable as a workbook.
    File,
    /// More than [`MAX_TABLES`] sheets.
    TooMany,
    /// A malformed cell or text, with the cell's row.
    Cell(Option<u64>),
}

impl From<quick_xml::Error> for Bad {
    fn from(_: quick_xml::Error) -> Bad {
        Bad::File
    }
}

impl From<AttrError> for Bad {
    fn from(_: AttrError) -> Bad {
        Bad::File
    }
}

/// One part as XML events. Mismatched end tags are an error (the default).
struct Part<'a, 'f> {
    xml: NsReader<BufReader<ZipFile<'a, BufReader<&'f File>>>>,
    /// The namespace of the part's own elements.
    own: &'static [&'static str],
    buf: Vec<u8>,
}

fn blank(t: &BytesText) -> bool {
    let t: &str = t.as_ref();
    t.bytes().all(|b| b.is_ascii_whitespace())
}

impl Part<'_, '_> {
    /// The next event, and for a start tag whether it is in the part's own
    /// namespace. The file format has no document types.
    fn next(&mut self) -> Result<(bool, Event<'_>), Bad> {
        self.buf.clear();
        let (ns, event) = self.xml.read_resolved_event_into(&mut self.buf)?;
        let own = matches!(ns, ResolveResult::Bound(n) if self.own.contains(&n.as_ref()));
        match event {
            Event::DocType(_) => Err(Bad::File),
            // calamine takes a form feed for a space here, the XML crate not.
            Event::Start(e) if e.attributes_raw().contains('\u{c}') => Err(Bad::File),
            e => Ok((own, e)),
        }
    }

    /// Reads the rest of an element that holds text only: whether there is
    /// any, or None when there are elements in it.
    fn text(&mut self) -> Result<Option<bool>, Bad> {
        let mut any = false;
        loop {
            match self.next()?.1 {
                Event::Text(_) | Event::CData(_) | Event::GeneralRef(_) => any = true,
                Event::End(_) => return Ok(Some(any)),
                Event::Start(_) => return Ok(None),
                Event::Eof => return Err(Bad::File),
                _ => {}
            }
        }
    }

    /// Reads the rest of an element; false when one of `names` is in it.
    fn skip(&mut self, names: &[&str]) -> Result<bool, Bad> {
        let mut depth = 0u32;
        loop {
            match self.next()?.1 {
                Event::Start(e) if names.contains(&e.local_name().as_ref()) => return Ok(false),
                Event::Start(_) => depth += 1,
                Event::End(_) if depth == 0 => return Ok(true),
                Event::End(_) => depth -= 1,
                Event::Eof => return Err(Bad::File),
                _ => {}
            }
        }
    }

    /// Reads the rest of a text of the form `t`, `r`, `rPh`, `phoneticPr`
    /// (a shared string or inline text); false when it has another form.
    fn rich_text(&mut self) -> Result<bool, Bad> {
        let mut last = 0;
        loop {
            let place = match self.next()? {
                (true, Event::Start(e)) => match e.local_name().as_ref() {
                    "t" => 1,
                    "r" => 2,
                    "rPh" => 3,
                    "phoneticPr" => 4,
                    _ => return Ok(false),
                },
                (_, Event::End(_)) => return Ok(true),
                (_, Event::Eof) => return Err(Bad::File),
                (_, Event::Text(t)) if blank(&t) => continue,
                (_, Event::Comment(_) | Event::PI(_)) => continue,
                _ => return Ok(false),
            };
            // Runs and phonetic runs may repeat.
            if place < last || (place == last && matches!(place, 1 | 4)) {
                return Ok(false);
            }
            last = place;
            let good = match place {
                2 => self.run()?,
                // calamine reads no text in it, but ends at these.
                3 => self.skip(&["rPh", "is", "si"])?,
                _ => self.text()?.is_some(),
            };
            if !good {
                return Ok(false);
            }
        }
    }

    /// Reads the rest of a text run: one `t`, with its properties before it.
    fn run(&mut self) -> Result<bool, Bad> {
        let mut last = 0;
        loop {
            let place = match self.next()? {
                (true, Event::Start(e)) => match e.local_name().as_ref() {
                    "rPr" => 1,
                    "t" => 2,
                    _ => return Ok(false),
                },
                (_, Event::End(_)) => return Ok(true),
                (_, Event::Eof) => return Err(Bad::File),
                (_, Event::Text(t)) if blank(&t) => continue,
                (_, Event::Comment(_) | Event::PI(_)) => continue,
                _ => return Ok(false),
            };
            if place <= last {
                return Ok(false);
            }
            last = place;
            let good = match place {
                1 => self.skip(&["t", "r", "rPh", "is", "si"])?,
                _ => self.text()?.is_some(),
            };
            if !good {
                return Ok(false);
            }
        }
    }
}

/// The attributes of an element, each once and with at most one prefix:
/// with more, what is the prefix differs between readers.
fn attributes<'a>(
    e: &'a BytesStart<'_>,
) -> impl Iterator<Item = Result<(&'a str, Cow<'a, str>), Bad>> {
    e.attributes().map(|a| {
        let a = a?;
        let key: &'a str = a.key.0;
        if key.matches(':').count() > 1 {
            return Err(Bad::File);
        }
        Ok((key, a.value))
    })
}

struct Relationship {
    id: String,
    kind: String,
    target: String,
}

impl Relationship {
    fn is(&self, kind: &str) -> bool {
        self.kind.rsplit('/').next() == Some(kind)
    }

    /// The part it points to, from the folder `dir` (empty or with a `/` at
    /// its end). Only plain paths, which every reader understands alike.
    fn path(&self, dir: &str) -> Result<String, Bad> {
        let path = match self.target.strip_prefix('/') {
            Some(absolute) => absolute.to_string(),
            None => format!("{dir}{}", self.target),
        };
        let plain = path.split('/').all(|s| !matches!(s, "" | "." | ".."))
            && !path.contains(['\\', '%', '&', '?', '#']);
        if plain {
            Ok(path)
        } else {
            Err(Bad::File)
        }
    }
}

struct SheetPart {
    name: String,
    path: String,
    /// Linked as a worksheet, not as a chart or dialog sheet.
    worksheet: bool,
}

/// Which of the parts a cell can refer to the workbook links. calamine reads
/// them without a link too, a spreadsheet program does not.
#[derive(Clone, Copy)]
struct Linked {
    strings: bool,
    styles: bool,
    /// There is a styles part without a link.
    stray_styles: bool,
}

impl Linked {
    /// Whether calamine uses the style `s` of a cell as it is meant. An
    /// empty one is the first style.
    fn style(self, s: &str) -> bool {
        let first = matches!(s, "" | "0");
        (first || number(s).is_some()) && (self.styles || (first && !self.stray_styles))
    }
}

struct Package<'f> {
    zip: ZipArchive<BufReader<&'f File>>,
    /// Part paths in lowercase with `/`, as calamine looks them up.
    parts: HashMap<Vec<u8>, usize>,
}

fn part_key(path: &[u8]) -> Vec<u8> {
    path.iter()
        .map(|&b| match b {
            b'\\' => b'/',
            _ => b.to_ascii_lowercase(),
        })
        .collect()
}

impl<'f> Package<'f> {
    fn open(f: &'f File) -> Result<Package<'f>, Bad> {
        let zip = ZipArchive::new(BufReader::new(f)).map_err(|_| Bad::File)?;
        let parts: HashMap<_, _> = zip
            .file_names_raw()
            .enumerate()
            .map(|(i, name)| (part_key(name), i))
            .collect();
        // Two parts of one path.
        if zip.has_duplicate_names() || parts.len() != zip.len() {
            return Err(Bad::File);
        }
        Ok(Package { zip, parts })
    }

    fn part(&mut self, path: &str, own: &'static [&'static str]) -> Result<Part<'_, 'f>, Bad> {
        let i = *self
            .parts
            .get(&part_key(path.as_bytes()))
            .ok_or(Bad::File)?;
        let opt = ZipReadOptions::new().enforce_header_consistency(true);
        let f = self
            .zip
            .by_index_with_options(i, opt)
            .map_err(|_| Bad::File)?;
        let mut xml = NsReader::from_reader(BufReader::new(f));
        xml.config_mut().expand_empty_elements = true;
        let buf = Vec::new();
        Ok(Part { xml, own, buf })
    }

    fn relationships(&mut self, path: &str) -> Result<Vec<Relationship>, Bad> {
        let mut part = self.part(path, PACKAGE)?;
        let (mut out, mut ids, mut depth, mut root) = (Vec::new(), HashSet::new(), 0, false);
        loop {
            match part.next()? {
                (true, Event::Start(e)) => {
                    match (depth, e.local_name().as_ref()) {
                        (0, "Relationships") if !root => root = true,
                        (1, "Relationship") => {
                            let rel = relationship(&e)?;
                            if !ids.insert(rel.id.clone()) {
                                return Err(Bad::File);
                            }
                            out.push(rel);
                        }
                        _ => return Err(Bad::File),
                    }
                    depth += 1;
                }
                (_, Event::Start(_)) => return Err(Bad::File),
                (_, Event::End(_)) => depth -= 1,
                (_, Event::Eof) if root && depth == 0 => return Ok(out),
                (_, Event::Eof) => return Err(Bad::File),
                _ => {}
            }
        }
    }

    /// Every sheet. Checks that the shared strings and styles are where
    /// calamine looks, and the text of the shared strings.
    fn sheets(&mut self) -> Result<(Vec<SheetPart>, Linked), Bad> {
        let mut docs = self.relationships("_rels/.rels")?;
        docs.retain(|r| r.is("officeDocument"));
        let [doc] = docs.as_slice() else {
            return Err(Bad::File);
        };
        let doc = doc.path("")?;
        let (dir, book) = doc.split_at(doc.rfind('/').map_or(0, |i| i + 1));
        let rels = self.relationships(&format!("{dir}_rels/{book}.rels"))?;
        let link = |kind: &str| {
            let mut found = rels.iter().filter(|r| r.is(kind));
            let Some(r) = found.next() else {
                return Ok(false);
            };
            let used = part_key(format!("{dir}{kind}.xml").as_bytes());
            if found.next().is_some() || part_key(r.path(dir)?.as_bytes()) != used {
                return Err(Bad::File);
            }
            Ok(true)
        };
        let styles = link("styles")?;
        let has_styles = self
            .parts
            .contains_key(&part_key(format!("{dir}styles.xml").as_bytes()));
        let linked = Linked {
            strings: link("sharedStrings")?,
            styles: styles && has_styles,
            stray_styles: !styles && has_styles,
        };
        let sheets = sheet_list(&mut self.part(&doc, MAIN)?, dir, &rels)?;
        let strings = format!("{dir}sharedStrings.xml");
        if self.parts.contains_key(&part_key(strings.as_bytes())) {
            check_strings(&mut self.part(&strings, MAIN)?)?;
        }
        Ok((sheets, linked))
    }
}

fn relationship(e: &BytesStart) -> Result<Relationship, Bad> {
    let (mut id, mut kind, mut target) = (String::new(), String::new(), String::new());
    for a in attributes(e) {
        let (key, value) = a?;
        match key {
            "Id" => id = value.into_owned(),
            "Type" => kind = value.into_owned(),
            "Target" => target = value.into_owned(),
            _ => {}
        }
    }
    // calamine compares these as written.
    if id.contains('&') || kind.contains('&') {
        return Err(Bad::File);
    }
    Ok(Relationship { id, kind, target })
}

/// The sheets of the workbook part, from `workbook/sheets/sheet` only.
fn sheet_list(
    part: &mut Part<'_, '_>,
    dir: &str,
    rels: &[Relationship],
) -> Result<Vec<SheetPart>, Bad> {
    let (mut out, mut names) = (Vec::<SheetPart>::new(), HashSet::new());
    let (mut depth, mut root, mut lists, mut in_list) = (0, false, 0, false);
    let mut date_systems = 0;
    loop {
        match part.next()? {
            (own, Event::Start(e)) => {
                let name = e.local_name();
                match (depth, name.as_ref()) {
                    (0, "workbook") if own && !root => root = true,
                    (0, _) | (_, "workbook") => return Err(Bad::File),
                    (1, "sheets") if own && lists == 0 => {
                        lists = 1;
                        in_list = true;
                    }
                    (2, "sheet") if own && in_list => {
                        let sheet = sheet_entry(&e, dir, rels)?;
                        if !names.insert(sheet.name.clone()) {
                            return Err(Bad::File);
                        }
                        out.push(sheet);
                        if out.len() > MAX_TABLES {
                            return Err(Bad::TooMany);
                        }
                    }
                    (_, "sheet" | "sheets") => return Err(Bad::File),
                    // The date system, which calamine takes from any of these.
                    (_, "workbookPr") => {
                        for a in attributes(&e) {
                            let (key, value) = a?;
                            if key != "date1904" {
                                continue;
                            }
                            date_systems += 1;
                            let known = matches!(&*value, "0" | "1" | "false" | "true");
                            if !(own && depth == 1 && known && date_systems == 1) {
                                return Err(Bad::File);
                            }
                        }
                    }
                    _ => {}
                }
                depth += 1;
            }
            (_, Event::End(_)) => {
                depth -= 1;
                in_list &= depth > 1;
            }
            (_, Event::Eof) if root && depth == 0 => return Ok(out),
            (_, Event::Eof) => return Err(Bad::File),
            _ => {}
        }
    }
}

fn sheet_entry(e: &BytesStart, dir: &str, rels: &[Relationship]) -> Result<SheetPart, Bad> {
    let (mut name, mut id) = (None, None);
    for a in attributes(e) {
        let (key, value) = a?;
        if key == "name" {
            name = Some(unescape(&value).map_err(|_| Bad::File)?.into_owned());
        } else if key.rsplit(':').next() == Some("id") && id.replace(value.into_owned()).is_some() {
            return Err(Bad::File);
        }
    }
    let rel = rels
        .iter()
        .find(|r| Some(&r.id) == id.as_ref())
        .ok_or(Bad::File)?;
    Ok(SheetPart {
        name: name.ok_or(Bad::File)?,
        path: rel.path(dir)?,
        worksheet: rel.is("worksheet"),
    })
}

/// The shared strings: a list of texts.
fn check_strings(part: &mut Part<'_, '_>) -> Result<(), Bad> {
    let (mut root, mut open) = (false, false);
    loop {
        let string = match part.next()? {
            (true, Event::Start(e)) => match e.local_name().as_ref() {
                "sst" if !root => {
                    (root, open) = (true, true);
                    continue;
                }
                "si" if open => true,
                "extLst" if open => false,
                _ => return Err(Bad::File),
            },
            (_, Event::Start(_)) => return Err(Bad::File),
            (_, Event::End(_)) => {
                open = false;
                continue;
            }
            (_, Event::Eof) if root && !open => return Ok(()),
            (_, Event::Eof) => return Err(Bad::File),
            _ => continue,
        };
        let good = if string {
            part.rich_text()?
        } else {
            part.skip(&["si", "sst"])?
        };
        if !good {
            return Err(Bad::Cell(None));
        }
    }
}

/// A sheet with at most one cell table, directly in its root element. A
/// worksheet has one; a chart or dialog sheet usually has none.
fn check_sheet(part: &mut Part<'_, '_>, worksheet: bool, linked: Linked) -> Result<(), Bad> {
    let (mut depth, mut root, mut table) = (0, false, false);
    loop {
        match part.next()? {
            (own, Event::Start(e)) => {
                let name = e.local_name();
                match (depth, name.as_ref()) {
                    (0, name) if own && !root && (!worksheet || name == "worksheet") => root = true,
                    (0, _) => return Err(Bad::File),
                    (1, "sheetData") if own && !table => {
                        table = true;
                        check_rows(part, linked)?;
                        continue;
                    }
                    (_, "sheetData") => return Err(Bad::File),
                    _ => {}
                }
                depth += 1;
            }
            (_, Event::End(_)) => depth -= 1,
            (_, Event::Eof) if root && depth == 0 && (table || !worksheet) => return Ok(()),
            (_, Event::Eof) => return Err(Bad::File),
            _ => {}
        }
    }
}

/// The rest of a cell table: rows of cells.
fn check_rows(part: &mut Part<'_, '_>, linked: Linked) -> Result<(), Bad> {
    let (mut row, mut in_row) = (0u64, false);
    loop {
        let (kind, sound) = match part.next()? {
            (true, Event::Start(e)) => match e.local_name().as_ref() {
                "row" if !in_row => {
                    in_row = true;
                    row += 1;
                    for a in attributes(&e) {
                        let (key, value) = a?;
                        if key == "r" {
                            row = number(&value).ok_or(Bad::File)?;
                        }
                    }
                    if !(1..=MAX_ROW).contains(&row) {
                        return Err(Bad::File);
                    }
                    continue;
                }
                "c" if in_row => {
                    // Sound: in its row, and refers to linked parts only.
                    let (mut kind, mut sound) = (Kind::Number, true);
                    for a in attributes(&e) {
                        // An attribute written twice too.
                        let (key, value) = a.map_err(|_| Bad::Cell(Some(row)))?;
                        match key {
                            "t" => kind = Kind::of(&value),
                            "s" => sound &= linked.style(&value),
                            "r" => {
                                let digits =
                                    value.trim_start_matches(|c: char| c.is_ascii_uppercase());
                                sound &= digits.len() < value.len() && number(digits) == Some(row);
                            }
                            _ => {}
                        }
                    }
                    (kind, sound && (linked.strings || kind != Kind::Shared))
                }
                _ => return Err(Bad::File),
            },
            (_, Event::End(_)) if in_row => {
                in_row = false;
                continue;
            }
            (_, Event::End(_)) => return Ok(()),
            (_, Event::Text(t)) if blank(&t) => continue,
            (_, Event::Comment(_) | Event::PI(_)) => continue,
            _ => return Err(Bad::File),
        };
        if !sound || !whole_cell(part, kind)? {
            return Err(Bad::Cell(Some(row)));
        }
    }
}

/// Digits only.
fn number(s: &str) -> Option<u64> {
    s.bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| s.parse().ok())
        .flatten()
}

/// A cell's type (`t`), as far as the check needs it.
#[derive(Clone, Copy, PartialEq)]
enum Kind {
    /// A number, also without a type: calamine takes one that it cannot
    /// read for text.
    Number,
    Bool,
    /// A shared string number.
    Shared,
    /// Text, an error or a date: calamine joins the pieces of the value.
    Joined,
    Inline,
    Unknown,
}

impl Kind {
    fn of(t: &str) -> Kind {
        match t {
            "n" => Kind::Number,
            "b" => Kind::Bool,
            "s" => Kind::Shared,
            "e" | "str" | "d" => Kind::Joined,
            "inlineStr" => Kind::Inline,
            _ => Kind::Unknown,
        }
    }
}

/// Reads the rest of a cell. False when it does not have the form the file
/// format gives it, or calamine would not use all of it.
fn whole_cell(part: &mut Part<'_, '_>, kind: Kind) -> Result<bool, Bad> {
    if kind == Kind::Unknown {
        return Ok(false);
    }
    let inline = kind == Kind::Inline;
    // The last child's place in the order `f`, `v`, `is`.
    let mut last = 0;
    // An inline cell's `v` is a copy of its text, which must follow.
    let mut needs_text = false;
    loop {
        let place = match part.next()? {
            (true, Event::Start(e)) => match e.local_name().as_ref() {
                "f" => 1,
                "v" => 2,
                "is" if inline => 3,
                _ => return Ok(false),
            },
            (_, Event::End(_)) => return Ok(!needs_text),
            (_, Event::Eof) => return Err(Bad::File),
            (_, Event::Text(t)) if blank(&t) => continue,
            (_, Event::Comment(_) | Event::PI(_)) => continue,
            _ => return Ok(false),
        };
        if place <= last {
            return Ok(false);
        }
        last = place;
        let good = match place {
            1 => part.text()?.is_some(),
            2 if inline => {
                let text = part.text()?;
                needs_text = text == Some(true);
                text.is_some()
            }
            2 => whole_value(part, kind)?,
            _ => {
                needs_text = false;
                part.rich_text()?
            }
        };
        if !good {
            return Ok(false);
        }
    }
}

/// Reads the rest of a `v` element; false when calamine would use only a
/// part of it, or take a bad number for text or for the first string.
fn whole_value(part: &mut Part<'_, '_>, kind: Kind) -> Result<bool, Bad> {
    loop {
        match part.next()?.1 {
            Event::Text(t) => {
                let t: &str = t.as_ref();
                let good = match kind {
                    Kind::Shared => number(t).is_some_and(|n| n <= u32::MAX.into()),
                    // Digits: not `NaN` or `inf`.
                    Kind::Number => {
                        t.ends_with(|c: char| c.is_ascii_digit() || c == '.')
                            && t.parse::<f64>().is_ok_and(f64::is_finite)
                    }
                    _ => true,
                };
                if !good {
                    return Ok(false);
                }
            }
            Event::GeneralRef(_) | Event::Comment(_) | Event::PI(_) if kind == Kind::Joined => {}
            Event::End(_) => return Ok(true),
            Event::Eof => return Err(Bad::File),
            _ => return Ok(false),
        }
    }
}

/// Refuses a workbook that does not have the form above. Gives the names of
/// the sheets checked, in the workbook's order. The file is rewound.
pub(crate) fn check_workbook(mut f: &File, file: &str) -> Result<Vec<String>, ShieldError> {
    let refuse = |table: Option<&str>, bad| match bad {
        Bad::TooMany => ShieldError::Limit("more than 64 tables"),
        Bad::Cell(row) => src_err(file, table, None, row, MALFORMED),
        Bad::File if table.is_some() => {
            src_err(file, table, None, None, "the sheet could not be read")
        }
        Bad::File => src_err(
            file,
            None,
            None,
            None,
            "the file is not a readable xlsx workbook",
        ),
    };
    let mut package = Package::open(f).map_err(|b| refuse(None, b))?;
    let (sheets, linked) = package.sheets().map_err(|b| refuse(None, b))?;
    for s in &sheets {
        package
            .part(&s.path, MAIN)
            .and_then(|mut part| check_sheet(&mut part, s.worksheet, linked))
            .map_err(|b| refuse(Some(&s.name), b))?;
    }
    f.rewind().map_err(|_| refuse(None, Bad::File))?;
    Ok(sheets.into_iter().map(|s| s.name).collect())
}
