//! A minimal xlsx writer for the import tests.
#![allow(dead_code)]

use std::io::Write;
use std::path::Path;

fn xml_esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn sheet_xml(rows: &[Vec<&str>], strings: &mut Vec<String>) -> String {
    let mut x = String::from(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>"#,
    );
    for (ri, row) in rows.iter().enumerate() {
        x.push_str(&format!(r#"<row r="{}">"#, ri + 1));
        for (ci, v) in row.iter().enumerate() {
            let r = format!("{}{}", (b'A' + ci as u8) as char, ri + 1);
            if v.is_empty() {
                continue;
            }
            if v.starts_with("<c") {
                // Cells as they are.
                x.push_str(v);
            } else if v.starts_with('#') {
                // A spreadsheet error cell (`#DIV/0!`).
                x.push_str(&format!(r#"<c r="{r}" t="e"><v>{}</v></c>"#, xml_esc(v)));
            } else if v.parse::<f64>().is_ok() {
                x.push_str(&format!(r#"<c r="{r}"><v>{v}</v></c>"#));
            } else {
                strings.push(v.to_string());
                x.push_str(&format!(
                    r#"<c r="{r}" t="s"><v>{}</v></c>"#,
                    strings.len() - 1
                ));
            }
        }
        x.push_str("</row>");
    }
    x.push_str("</sheetData></worksheet>");
    x
}

/// A sheet, the last part of its relationship type, and its `state`.
pub struct Sheet<'a> {
    pub name: &'a str,
    pub kind: &'a str,
    pub state: &'a str,
    pub rows: Vec<Vec<&'a str>>,
}

/// A workbook of plain visible worksheets.
pub fn write_xlsx(path: &Path, sheets: &[(&str, Vec<Vec<&str>>)]) {
    let sheets: Vec<Sheet> = sheets
        .iter()
        .map(|(name, rows)| Sheet {
            name,
            kind: "worksheet",
            state: "visible",
            rows: rows.clone(),
        })
        .collect();
    write_workbook(path, &sheets);
}

/// A zip file of these parts.
pub fn write_parts(path: &Path, parts: &[(&str, &str)]) {
    use zip::write::SimpleFileOptions;
    let opt = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    let mut z = zip::ZipWriter::new(std::fs::File::create(path).unwrap());
    for (name, body) in parts {
        z.start_file(*name, opt).unwrap();
        z.write_all(body.as_bytes()).unwrap();
    }
    z.finish().unwrap();
}

pub fn write_workbook(path: &Path, sheets: &[Sheet]) {
    let mut strings = Vec::new();
    let sheet_xmls: Vec<String> = sheets
        .iter()
        .map(|s| sheet_xml(&s.rows, &mut strings))
        .collect();
    let mut ct = String::from(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/sharedStrings.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/>"#,
    );
    let mut wb = String::from(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>"#,
    );
    let mut rels = String::from(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">"#,
    );
    for (i, s) in sheets.iter().enumerate() {
        let n = i + 1;
        let base = if s.kind.starts_with("xl") {
            "http://schemas.microsoft.com/office/2006/relationships"
        } else {
            "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
        };
        ct.push_str(&format!(r#"<Override PartName="/xl/worksheets/sheet{n}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>"#));
        wb.push_str(&format!(
            r#"<sheet name="{}" sheetId="{n}" state="{}" r:id="rId{n}"/>"#,
            xml_esc(s.name),
            s.state
        ));
        rels.push_str(&format!(
            r#"<Relationship Id="rId{n}" Type="{base}/{}" Target="worksheets/sheet{n}.xml"/>"#,
            s.kind
        ));
    }
    let ss_id = sheets.len() + 1;
    rels.push_str(&format!(r#"<Relationship Id="rId{ss_id}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings" Target="sharedStrings.xml"/></Relationships>"#));
    ct.push_str("</Types>");
    wb.push_str("</sheets></workbook>");
    let mut ss = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="{0}" uniqueCount="{0}">"#,
        strings.len()
    );
    for s in &strings {
        ss.push_str(&format!("<si><t>{}</t></si>", xml_esc(s)));
    }
    ss.push_str("</sst>");
    let names: Vec<String> = (1..=sheets.len())
        .map(|n| format!("xl/worksheets/sheet{n}.xml"))
        .collect();
    let mut parts = vec![
        ("[Content_Types].xml", ct.as_str()),
        (
            "_rels/.rels",
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>"#,
        ),
        ("xl/workbook.xml", &wb),
        ("xl/_rels/workbook.xml.rels", &rels),
        ("xl/sharedStrings.xml", &ss),
    ];
    for (name, x) in names.iter().zip(&sheet_xmls) {
        parts.push((name, x));
    }
    write_parts(path, &parts);
}
