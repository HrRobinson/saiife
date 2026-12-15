//! A check of every cell's XML before calamine reads an xlsx workbook.
//!
//! calamine does not say when it uses only a part of a cell: of two values
//! the last one wins, and some malformed content is skipped or replaced. A
//! spreadsheet program shows something else, or refuses the file. So a cell
//! must have the form the file format gives it (`f`, `v`, `is`, in this
//! order, each at most once, `is` only for inline text) and a value that
//! calamine reads as a whole. Anything else refuses the workbook.
//!
//! The sheets are found the way calamine 0.39 finds them, and the parts are
//! read as a stream with the zip and XML crates calamine uses.

use crate::error::ShieldError;
use crate::source::{src_err, MAX_TABLES};
use quick_xml::escape::unescape;
use quick_xml::events::Event;
use quick_xml::Reader;
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufReader, Seek};
use zip::read::{ZipArchive, ZipFile, ZipReadOptions};

pub(crate) const MALFORMED: &str =
    "a cell is malformed; open the workbook in a spreadsheet program and save it again";

/// Why a part is refused. Carries no text of the file.
enum Bad {
    /// Not readable as a workbook.
    File,
    /// More than [`MAX_TABLES`] sheets.
    TooMany,
    /// A malformed cell, with the row its reference gives.
    Cell(Option<u64>),
}

impl From<quick_xml::Error> for Bad {
    fn from(_: quick_xml::Error) -> Bad {
        Bad::File
    }
}

impl From<quick_xml::events::attributes::AttrError> for Bad {
    fn from(_: quick_xml::events::attributes::AttrError) -> Bad {
        Bad::File
    }
}

type Part<'a, 'f> = Reader<BufReader<ZipFile<'a, BufReader<&'f File>>>>;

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
        let parts = zip
            .file_names_raw()
            .enumerate()
            .map(|(i, name)| (part_key(name), i))
            .collect();
        Ok(Package { zip, parts })
    }

    fn part(&mut self, path: &str) -> Result<Part<'_, 'f>, Bad> {
        let i = *self
            .parts
            .get(&part_key(path.as_bytes()))
            .ok_or(Bad::File)?;
        let opt = ZipReadOptions::new().enforce_header_consistency(true);
        let f = self
            .zip
            .by_index_with_options(i, opt)
            .map_err(|_| Bad::File)?;
        // Mismatched end tags are an error here (the default).
        let mut xml = Reader::from_reader(BufReader::new(f));
        xml.config_mut().expand_empty_elements = true;
        Ok(xml)
    }

    /// The relationships of a part: id, type and target, as written.
    fn relationships(&mut self, path: &str) -> Result<Vec<[String; 3]>, Bad> {
        let mut xml = self.part(path)?;
        let (mut buf, mut out) = (Vec::new(), Vec::new());
        loop {
            buf.clear();
            match xml.read_event_into(&mut buf)? {
                Event::Start(e) if e.local_name().as_ref() == "Relationship" => {
                    let mut rel = <[String; 3]>::default();
                    for a in e.attributes() {
                        let a = a?;
                        match a.key.as_ref() {
                            "Id" => rel[0] = a.value.into_owned(),
                            "Type" => rel[1] = a.value.into_owned(),
                            "Target" => rel[2] = a.value.into_owned(),
                            _ => {}
                        }
                    }
                    out.push(rel);
                }
                Event::End(e) if e.local_name().as_ref() == "Relationships" => return Ok(out),
                Event::Eof => return Err(Bad::File),
                _ => {}
            }
        }
    }

    /// The name and the part path of every sheet.
    fn sheets(&mut self) -> Result<Vec<(String, String)>, Bad> {
        let doc = self
            .relationships("_rels/.rels")?
            .into_iter()
            .rfind(|r| r[1].ends_with("/relationships/officeDocument"))
            .ok_or(Bad::File)?;
        let doc = unescape(&doc[2]).map_err(|_| Bad::File)?.into_owned();
        let (dir, book) = doc.split_at(doc.rfind('/').map_or(0, |i| i + 1));
        let dir = dir.strip_prefix('/').unwrap_or(dir);
        let targets: HashMap<String, String> = self
            .relationships(&format!("{dir}_rels/{book}.rels"))?
            .into_iter()
            .map(|[id, _, target]| (id, target))
            .collect();
        let mut xml = self.part(&format!("{dir}{book}"))?;
        let (mut buf, mut out) = (Vec::new(), Vec::new());
        loop {
            buf.clear();
            match xml.read_event_into(&mut buf)? {
                Event::Start(e) if e.local_name().as_ref() == "sheet" => {
                    let (mut name, mut id) = (String::new(), String::new());
                    for a in e.attributes() {
                        let a = a?;
                        if a.key.as_ref() == "name" {
                            name = unescape(&a.value).map_err(|_| Bad::File)?.into_owned();
                        } else if a.key.local_name().as_ref() == "id" {
                            id = a.value.into_owned();
                        }
                    }
                    let target = targets.get(&id).ok_or(Bad::File)?;
                    let path = match target.strip_prefix('/') {
                        Some(absolute) => absolute.to_string(),
                        None => format!("{dir}{target}"),
                    };
                    out.push((name, path));
                    if out.len() > MAX_TABLES {
                        return Err(Bad::TooMany);
                    }
                }
                Event::End(e) if e.local_name().as_ref() == "workbook" => return Ok(out),
                Event::Eof => return Err(Bad::File),
                _ => {}
            }
        }
    }
}

/// A cell's type (`t`), as far as the check needs it.
#[derive(Clone, Copy, PartialEq)]
enum Kind {
    /// A number (also without a type) or a boolean.
    Plain,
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
            "n" | "b" => Kind::Plain,
            "s" => Kind::Shared,
            "e" | "str" | "d" => Kind::Joined,
            "inlineStr" => Kind::Inline,
            _ => Kind::Unknown,
        }
    }
}

/// Every cell of a sheet. A part without cell data (a chart sheet) is fine.
fn check_sheet(xml: &mut Part<'_, '_>) -> Result<(), Bad> {
    let mut buf = Vec::new();
    loop {
        buf.clear();
        match xml.read_event_into(&mut buf)? {
            Event::Start(e) if e.local_name().as_ref() == "sheetData" => break,
            Event::Eof => return Ok(()),
            _ => {}
        }
    }
    let mut inner = Vec::new();
    loop {
        buf.clear();
        match xml.read_event_into(&mut buf)? {
            Event::Start(e) if e.local_name().as_ref() == "c" => {
                let (mut kind, mut row) = (None, None);
                for a in e.attributes() {
                    // An attribute written twice too.
                    let a = a.map_err(|_| Bad::Cell(row))?;
                    match a.key.as_ref() {
                        "t" => kind = Some(Kind::of(&a.value)),
                        "r" => {
                            let digits = a.value.trim_start_matches(|c: char| !c.is_ascii_digit());
                            row = digits.parse().ok();
                        }
                        _ => {}
                    }
                }
                if !whole_cell(xml, kind.unwrap_or(Kind::Plain), &mut inner)? {
                    return Err(Bad::Cell(row));
                }
            }
            Event::End(e) if e.local_name().as_ref() == "sheetData" => return Ok(()),
            Event::Eof => return Err(Bad::File),
            _ => {}
        }
    }
}

/// Reads the rest of a cell. False when it does not have the form the file
/// format gives it, or calamine would not use all of it.
fn whole_cell(xml: &mut Part<'_, '_>, kind: Kind, buf: &mut Vec<u8>) -> Result<bool, Bad> {
    if kind == Kind::Unknown {
        return Ok(false);
    }
    let inline = kind == Kind::Inline;
    // The last child's place in the order `f`, `v`, `is`.
    let mut last = 0;
    // An inline cell's `v` is a copy of its text, which must follow.
    let mut needs_text = false;
    loop {
        buf.clear();
        let place = match xml.read_event_into(buf)? {
            Event::Start(e) => match e.local_name().as_ref() {
                "f" => 1,
                "v" => 2,
                "is" if inline => 3,
                _ => return Ok(false),
            },
            Event::End(_) => return Ok(!needs_text),
            Event::Eof => return Err(Bad::File),
            _ => continue,
        };
        if place <= last {
            return Ok(false);
        }
        last = place;
        match place {
            2 if inline => needs_text = skip(xml, buf)?,
            2 => {
                if !whole_value(xml, kind, buf)? {
                    return Ok(false);
                }
            }
            _ => {
                skip(xml, buf)?;
                needs_text = false;
            }
        }
    }
}

/// Reads the rest of a `v` element; false when calamine would use only a
/// part of it, or take a bad shared string number for the first string.
fn whole_value(xml: &mut Part<'_, '_>, kind: Kind, buf: &mut Vec<u8>) -> Result<bool, Bad> {
    loop {
        buf.clear();
        match xml.read_event_into(buf)? {
            Event::Text(t) => {
                let t: &str = t.as_ref();
                if kind == Kind::Shared
                    && !(t.bytes().all(|b| b.is_ascii_digit()) && t.parse::<u32>().is_ok())
                {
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

/// Reads to the end of the element just started; whether it has any content.
fn skip(xml: &mut Part<'_, '_>, buf: &mut Vec<u8>) -> Result<bool, Bad> {
    let (mut depth, mut content) = (0u32, false);
    loop {
        buf.clear();
        match xml.read_event_into(buf)? {
            Event::Start(_) => depth += 1,
            Event::End(_) if depth == 0 => return Ok(content),
            Event::End(_) => depth -= 1,
            Event::Eof => return Err(Bad::File),
            _ => {}
        }
        content = true;
    }
}

/// Refuses a workbook with a malformed cell in any sheet. The file is
/// rewound.
pub(crate) fn check_cells(mut f: &File, file: &str) -> Result<(), ShieldError> {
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
    for (name, path) in package.sheets().map_err(|b| refuse(None, b))? {
        package
            .part(&path)
            .and_then(|mut xml| check_sheet(&mut xml))
            .map_err(|b| refuse(Some(&name), b))?;
    }
    f.rewind().map_err(|_| refuse(None, Bad::File))
}
