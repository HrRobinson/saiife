//! The deterministic synthetic company dataset: a Danish/English trading
//! company with customers, products, invoices, invoice lines and payments.
//!
//! Every value is made up from a seed: no real people and no real data.
//! - Names come from fixed lists (with æ, ø, å); a share of first names are
//!   double ("Anne Marie"), so namesakes and multi-token names both occur.
//! - CPR-shaped ids (`cpr` column) are `DDMMYY-SSSS` that cannot belong
//!   to anyone: the serial starts with 4 and YY is 27..=36, which by the
//!   CPR century rule means a birth date in 2027..=2036 (in the future);
//!   the check digit also FAILS modulus 11. They still look like CPRs to
//!   `classify::checks::cpr`, which is the point.
//! - Emails are `@example.invalid`; phones use the `+45 00` prefix no
//!   Danish number has.

use rusqlite::{params, Connection};
use std::path::Path;

/// SplitMix64: small, fast, deterministic.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed)
    }
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    pub fn below(&mut self, n: u64) -> u64 {
        if n == 0 {
            0
        } else {
            self.next_u64() % n
        }
    }
    pub fn pick<'a>(&mut self, xs: &[&'a str]) -> &'a str {
        xs[self.below(xs.len() as u64) as usize]
    }
    /// True with probability `pct` percent.
    pub fn chance(&mut self, pct: u64) -> bool {
        self.below(100) < pct
    }
}

pub const FIRST: &[&str] = &[
    "Søren",
    "Åse",
    "Anna",
    "Mette",
    "Jens",
    "Lars",
    "Freja",
    "Mads",
    "Ida",
    "Niels",
    "Karen",
    "Emil",
    "Oliver",
    "Emma",
    "James",
    "Sophie",
    "Thomas",
    "Lucy",
    "Bjørn",
    "Sørine",
    "Ærling",
    "Kirsten",
    "Henrik",
    "Birgitte",
    "Rasmus",
    "Maja",
    "Frederik",
    "Signe",
    "Christian",
    "Katrine",
    "Margrethe",
    "Nikolaj",
    "Elisabeth",
    "William",
    "Robert",
    "Katherine",
    "Jesper",
    "Louise",
    "Mikkel",
    "Camilla",
    "Anders",
    "Pernille",
    "Morten",
    "Charlotte",
    "Steffen",
    "Dorthe",
    "Torben",
    "Helle",
    "Poul",
    "Gitte",
    "Ulrik",
    "Vibeke",
    "Østen",
    "Åge",
    "Benedikte",
    "Rikke",
    "Kasper",
    "Line",
    "Jonas",
    "Astrid",
];

/// Second first names: about one customer in five has one ("Anne Marie").
pub const MIDDLE: &[&str] = &["Marie", "Louise", "Kristian", "Juul", "Sofie", "Peter"];

pub const LAST: &[&str] = &[
    "Østergård",
    "Berg",
    "Ærø",
    "Jensen",
    "Nielsen",
    "Hansen",
    "Pedersen",
    "Andersen",
    "Larsen",
    "Møller",
    "Smith",
    "Taylor",
    "Brown",
    "Wilson",
    "Kjær",
    "Søndergaard",
    "Lund",
    "Holm",
    "Frederiksen",
    "Madsen",
    "Bækgaard",
    "Rasmussen",
    "Thomsen",
    "Christiansen",
    "Poulsen",
    "Johansen",
    "Knudsen",
    "Mortensen",
    "Kristensen",
    "Vestergaard",
    "Dalgaard",
    "Skovgård",
    "Lindqvist",
    "Fogh",
    "Brøndum",
    "Hjort",
    "Krogh",
    "Winther",
    "Nørgaard",
    "Abildgaard",
    "Ravn",
    "Dyhr",
    "Bach",
    "Clausen",
    "Bisgaard",
    "Gyldenløve",
    "Højer",
    "Iversen",
    "Juhl",
    "Lykke",
    "Mørch",
    "Overgaard",
    "Riis",
    "Steen",
    "Toft",
    "Ulstrup",
    "Wæver",
    "Zachariassen",
    "Ågesen",
    "Øhlenschlæger",
];

/// Nicknames a coworker uses for a first name (the data has the full one).
pub const NICKNAMES: &[(&str, &str)] = &[
    ("Lars", "Lasse"),
    ("Nikolaj", "Niko"),
    ("Katrine", "Trine"),
    ("Margrethe", "Grethe"),
    ("Elisabeth", "Lise"),
    ("Christian", "Chris"),
    ("William", "Bill"),
    ("Robert", "Bob"),
    ("Katherine", "Kate"),
    ("Thomas", "Tom"),
    ("James", "Jim"),
    ("Frederik", "Frede"),
];

/// Made-up names that the generator never uses: people not in the data.
pub const OUTSIDERS: &[&str] = &[
    "Ingeborg Tusindfryd",
    "Bartholomew Quince",
    "Valdemar Rønnebær",
    "Gunhild Snefnug",
    "Peregrine Ashdown",
    "Hjalmar Lyngbløm",
    "Theodora Wexley",
    "Svend Kornblomst",
    "Cornelius Fairweather",
    "Ragnhild Ålekvist",
    "Ottilie Bramblewood",
    "Eskild Mosegrøn",
];

/// (city, first postcode). Danish and a few English branch cities.
pub const CITY: &[(&str, u32)] = &[
    ("København", 1050),
    ("Aarhus", 8000),
    ("Odense", 5000),
    ("Aalborg", 9000),
    ("Ærøskøbing", 5970),
    ("Esbjerg", 6700),
    ("Køge", 4600),
    ("Næstved", 4700),
    ("Hørsholm", 2970),
    ("Søborg", 2860),
    ("Randers", 8900),
    ("Kolding", 6000),
    ("Horsens", 8700),
    ("Vejle", 7100),
    ("Roskilde", 4000),
    ("Helsingør", 3000),
    ("Silkeborg", 8600),
    ("Fredericia", 7000),
    ("Svendborg", 5700),
    ("Rønne", 3700),
    ("London", 1001),
    ("Leeds", 2001),
];

const STREET: &[&str] = &[
    "Vestergade",
    "Østergade",
    "Nørregade",
    "Søndergade",
    "Algade",
    "Kirkevej",
    "Skovvej",
    "Strandvejen",
    "Bøgevej",
    "Ågade",
    "Mølleparken",
    "High Street",
    "Church Lane",
];

pub const SEGMENT: &[&str] = &["privat", "erhverv", "offentlig", "vip"];
/// (status, weight %).
pub const STATUS: &[(&str, u64)] = &[("paid", 70), ("open", 18), ("overdue", 9), ("credited", 3)];
pub const PAY_METHOD: &[&str] = &["kort", "overførsel", "mobilepay"];

/// (name, category, unit, price in øre range lo..hi).
pub const PRODUCTS: &[(&str, &str, &str, u64, u64)] = &[
    ("Egeparket natur", "gulve", "m²", 34_900, 52_900),
    ("Askeparket hvid", "gulve", "m²", 29_900, 44_900),
    ("Vinylgulv grå", "gulve", "m²", 14_900, 24_900),
    ("Klinker antracit", "fliser", "m²", 19_900, 39_900),
    ("Vægfliser blank", "fliser", "m²", 17_900, 29_900),
    ("Mosaik havblå", "fliser", "m²", 49_900, 89_900),
    ("Vægmaling hvid", "maling", "L", 5_900, 12_900),
    ("Loftmaling mat", "maling", "L", 4_900, 9_900),
    ("Træbeskyttelse teak", "maling", "L", 8_900, 15_900),
    ("Grunder universal", "maling", "L", 6_900, 11_900),
    ("Akkuboremaskine", "værktøj", "stk", 79_900, 199_900),
    ("Vinkelsliber", "værktøj", "stk", 49_900, 129_900),
    ("Hammer klo", "værktøj", "stk", 9_900, 24_900),
    ("Vaterpas aluminium", "værktøj", "stk", 14_900, 34_900),
    ("Skruetvinge", "værktøj", "stk", 7_900, 19_900),
    ("Kaffebønner espresso", "kaffe", "kg", 14_900, 29_900),
    ("Kaffebønner mild", "kaffe", "kg", 12_900, 24_900),
    ("Te grøn", "kaffe", "kg", 19_900, 39_900),
    ("Montering", "service", "time", 49_500, 79_500),
    ("Rådgivning", "service", "time", 89_500, 129_500),
    ("Opmåling", "service", "time", 39_500, 59_500),
    ("Skruer rustfri", "beslag", "stk", 900, 2_900),
    ("Hængsler messing", "beslag", "stk", 2_900, 8_900),
    ("Dørgreb stål", "beslag", "stk", 14_900, 39_900),
    (
        "Isolering mineraluld",
        "byggematerialer",
        "m²",
        4_900,
        9_900,
    ),
    ("Gipsplade standard", "byggematerialer", "m²", 3_900, 6_900),
    ("Krydsfiner birk", "byggematerialer", "m²", 19_900, 34_900),
    (
        "Terrassebrædder fyr",
        "byggematerialer",
        "m²",
        24_900,
        39_900,
    ),
    ("Fugemasse hvid", "byggematerialer", "stk", 5_900, 9_900),
    ("Silikone klar", "byggematerialer", "stk", 4_900, 8_900),
];

/// Free-text notes on invoices. `{first}` and `{city}` are filled in.
const NOTE: &[&str] = &[
    "",
    "",
    "",
    "",
    "",
    "rykker sendt",
    "betalt med kort",
    "kunden ringede om fakturaen",
    "levering til {city}",
    "{first} bad om ny forfaldsdato",
    "reminder sent",
    "paid by card",
    "called {first} about the invoice",
    "delivered to {city}",
    "afhentes i butikken",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Size {
    pub customers: u64,
    pub invoices: u64,
}

impl Size {
    /// `small` (CI), `medium`, `3m` (owner only: 3M customers, 9M invoices),
    /// or `<customers>` with 3 invoices each.
    pub fn parse(s: &str) -> Option<Size> {
        let c = match s {
            "small" => 5_000,
            "medium" => 100_000,
            "3m" => 3_000_000,
            n => n.parse().ok().filter(|n| *n >= 200)?,
        };
        Some(Size {
            customers: c,
            invoices: c * 3,
        })
    }
}

/// The first day of the invoice period (inclusive) and its last year.
pub const FIRST_YEAR: u32 = 2023;
pub const LAST_YEAR: u32 = 2026;
/// Invoices run to the end of October 2026.
pub const LAST_MONTH_2026: u32 = 10;

fn days_in(y: u32, m: u32) -> u32 {
    match m {
        2 if (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days since 1970-01-01 for a civil date, and back (Howard Hinnant).
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = i64::from((m + 9) % 12);
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn iso(days: i64) -> String {
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02}")
}

/// A date in 2027..=2036: with a serial starting with 4 the CPR century
/// rule places it in the future, so no living person has it.
fn birth(r: &mut Rng) -> (u32, u32, u32) {
    let y = 2027 + r.below(10) as u32;
    let m = 1 + r.below(12) as u32;
    let d = 1 + r.below(u64::from(days_in(y, m))) as u32;
    (y, m, d)
}

/// The modulus-11 check of a CPR-shaped `DDMMYY-SSSS`.
pub fn cpr_mod11_ok(code: &str) -> bool {
    let digits: Vec<u32> = code.chars().filter_map(|c| c.to_digit(10)).collect();
    if digits.len() != 10 {
        return false;
    }
    const W: [u32; 10] = [4, 3, 2, 7, 6, 5, 4, 3, 2, 1];
    digits.iter().zip(W).map(|(d, w)| d * w).sum::<u32>() % 11 == 0
}

/// A synthetic CPR-shaped id for a birth date whose check digit FAILS
/// modulus 11 (see the module doc).
pub fn synthetic_cpr(r: &mut Rng, (y, m, d): (u32, u32, u32)) -> String {
    const W: [u32; 9] = [4, 3, 2, 7, 6, 5, 4, 3, 2];
    let seq = 400 + r.below(100) as u32;
    let first9 = [
        d / 10,
        d % 10,
        m / 10,
        m % 10,
        (y / 10) % 10,
        y % 10,
        seq / 100,
        (seq / 10) % 10,
        seq % 10,
    ];
    let sum: u32 = first9.iter().zip(W).map(|(a, w)| a * w).sum();
    let valid = (11 - sum % 11) % 11;
    // Any digit but the valid one (10 means no digit is valid: any works).
    let check = (valid + 1 + r.below(9) as u32) % 10;
    let check = if check == valid {
        (check + 1) % 10
    } else {
        check
    };
    format!("{d:02}{m:02}{:02}-{seq:03}{check}", y % 100)
}

pub fn ascii_fold(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars().flat_map(char::to_lowercase) {
        match c {
            'æ' => o.push_str("ae"),
            'ø' => o.push_str("oe"),
            'å' => o.push_str("aa"),
            c if c.is_ascii_alphanumeric() => o.push(c),
            _ => {}
        }
    }
    o
}

const SCHEMA_SQL: &str = "
CREATE TABLE customers(
  id INTEGER PRIMARY KEY, first_name TEXT NOT NULL, last_name TEXT NOT NULL,
  email TEXT NOT NULL, phone TEXT NOT NULL, cpr TEXT NOT NULL, address TEXT NOT NULL,
  postcode INTEGER NOT NULL, city TEXT NOT NULL, segment TEXT NOT NULL, created DATE NOT NULL);
CREATE TABLE products(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, category TEXT NOT NULL, unit TEXT NOT NULL,
  unit_price REAL NOT NULL);
CREATE TABLE invoices(
  id INTEGER PRIMARY KEY, customer_id INTEGER NOT NULL, issued DATE NOT NULL, due DATE NOT NULL,
  status TEXT NOT NULL, total REAL NOT NULL, notes TEXT);
CREATE TABLE invoice_lines(
  id INTEGER PRIMARY KEY, invoice_id INTEGER NOT NULL, product_id INTEGER NOT NULL,
  quantity REAL NOT NULL, unit_price REAL NOT NULL, amount REAL NOT NULL);
CREATE TABLE payments(
  id INTEGER PRIMARY KEY, invoice_id INTEGER NOT NULL, paid_on DATE NOT NULL,
  amount REAL NOT NULL, method TEXT NOT NULL);
";

/// What a generation wrote.
#[derive(Debug, Clone, Copy, Default)]
pub struct GenStats {
    pub customers: u64,
    pub products: u64,
    pub invoices: u64,
    pub lines: u64,
    pub payments: u64,
    pub bytes: u64,
}

fn sq(e: rusqlite::Error) -> String {
    format!("sqlite: {e}")
}

/// Writes the dataset as one SQLite file (`path`, which must not exist).
/// One in ten customers never gets an invoice.
pub fn generate(path: &Path, size: Size, seed: u64) -> Result<GenStats, String> {
    if path.exists() {
        return Err(format!("{} exists", path.display()));
    }
    let mut conn = Connection::open(path).map_err(sq)?;
    conn.execute_batch("PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF;")
        .map_err(sq)?;
    conn.execute_batch(SCHEMA_SQL).map_err(sq)?;
    conn.execute(
        "CREATE TABLE bench_meta(customers INTEGER, invoices INTEGER, seed INTEGER)",
        [],
    )
    .map_err(sq)?;
    conn.execute(
        "INSERT INTO bench_meta VALUES (?1, ?2, ?3)",
        params![size.customers as i64, size.invoices as i64, seed as i64],
    )
    .map_err(sq)?;
    let mut r = Rng::new(seed);
    let mut st = GenStats::default();
    let tx = conn.transaction().map_err(sq)?;

    // Products.
    let mut prices: Vec<(f64, &str)> = Vec::with_capacity(PRODUCTS.len());
    {
        let mut ins = tx
            .prepare("INSERT INTO products VALUES (?1, ?2, ?3, ?4, ?5)")
            .map_err(sq)?;
        for (i, (name, cat, unit, lo, hi)) in PRODUCTS.iter().enumerate() {
            let ore = lo + r.below(hi - lo) / 100 * 100;
            let price = ore as f64 / 100.0;
            ins.execute(params![i as i64 + 1, name, cat, unit, price])
                .map_err(sq)?;
            prices.push((price, unit));
            st.products += 1;
        }
    }

    // Customers: their first name and city are kept for the notes.
    let n = size.customers;
    let mut first_of: Vec<u16> = Vec::with_capacity(n as usize);
    let mut city_of: Vec<u8> = Vec::with_capacity(n as usize);
    {
        let mut ins = tx
            .prepare("INSERT INTO customers VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)")
            .map_err(sq)?;
        let created0 = days_from_civil(2015, 1, 1);
        let created1 = days_from_civil(2026, 10, 31);
        for id in 1..=n as i64 {
            let fi = r.below(FIRST.len() as u64) as usize;
            let first = if r.chance(20) {
                format!("{} {}", FIRST[fi], r.pick(MIDDLE))
            } else {
                FIRST[fi].to_string()
            };
            let last = r.pick(LAST);
            let ci = r.below(CITY.len() as u64) as usize;
            let (city, pc) = CITY[ci];
            let email = format!(
                "{}.{}.{id}@example.invalid",
                ascii_fold(&first),
                ascii_fold(last)
            );
            let phone = format!(
                "+45 00 {:02} {:02} {:02}",
                r.below(100),
                r.below(100),
                r.below(100)
            );
            let born = birth(&mut r);
            let cpr = synthetic_cpr(&mut r, born);
            let address = format!("{} {}", r.pick(STREET), 1 + r.below(120));
            let postcode = pc + r.below(9) as u32;
            let seg = match r.below(100) {
                0..=59 => SEGMENT[0],
                60..=89 => SEGMENT[1],
                90..=96 => SEGMENT[2],
                _ => SEGMENT[3],
            };
            let created = iso(created0 + r.below((created1 - created0) as u64) as i64);
            ins.execute(params![
                id, first, last, email, phone, cpr, address, postcode, city, seg, created
            ])
            .map_err(sq)?;
            first_of.push(fi as u16);
            city_of.push(ci as u8);
            st.customers += 1;
        }
    }

    // Invoices, their lines and payments. Customers 1 in 10 (by a keyed
    // pick) never get one.
    {
        let mut inv = tx
            .prepare("INSERT INTO invoices VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)")
            .map_err(sq)?;
        let mut line = tx
            .prepare("INSERT INTO invoice_lines VALUES (?1, ?2, ?3, ?4, ?5, ?6)")
            .map_err(sq)?;
        let mut pay = tx
            .prepare("INSERT INTO payments VALUES (?1, ?2, ?3, ?4, ?5)")
            .map_err(sq)?;
        let d0 = days_from_civil(i64::from(FIRST_YEAR), 1, 1);
        let d1 = days_from_civil(i64::from(LAST_YEAR), LAST_MONTH_2026, 31);
        let (mut line_id, mut pay_id) = (0i64, 0i64);
        for id in 1..=size.invoices as i64 {
            let cid = loop {
                let c = 1 + r.below(n) as i64;
                if !never_invoiced(c, seed) {
                    break c;
                }
            };
            let issued_d = d0 + r.below((d1 - d0 + 1) as u64) as i64;
            let issued = iso(issued_d);
            let due = iso(issued_d + 30);
            let mut w = r.below(100);
            let mut status = STATUS[0].0;
            for (s, p) in STATUS {
                if w < *p {
                    status = s;
                    break;
                }
                w -= p;
            }
            let nlines = 1 + r.below(3);
            let mut total_ore: i64 = 0;
            for _ in 0..nlines {
                let pi = r.below(prices.len() as u64) as usize;
                let (price, unit) = prices[pi];
                // Quantities in halves for m², kg, L and hours; whole pieces.
                let q = match unit {
                    "stk" => (1 + r.below(20)) as f64,
                    _ => (1 + r.below(80)) as f64 / 2.0,
                };
                let amount_ore = (q * price * 100.0).round() as i64;
                total_ore += amount_ore;
                line_id += 1;
                line.execute(params![
                    line_id,
                    id,
                    pi as i64 + 1,
                    q,
                    price,
                    amount_ore as f64 / 100.0
                ])
                .map_err(sq)?;
                st.lines += 1;
            }
            let ci = (cid - 1) as usize;
            let note = r
                .pick(NOTE)
                .replace("{first}", FIRST[usize::from(first_of[ci])])
                .replace("{city}", CITY[usize::from(city_of[ci])].0);
            let note = (!note.is_empty()).then_some(note);
            inv.execute(params![
                id,
                cid,
                issued,
                due,
                status,
                total_ore as f64 / 100.0,
                note
            ])
            .map_err(sq)?;
            st.invoices += 1;
            // Paid invoices have one payment; some open ones a part payment.
            let part = match status {
                "paid" => Some(total_ore),
                "open" | "overdue" if r.chance(25) => Some(total_ore / 2),
                _ => None,
            };
            if let Some(ore) = part {
                pay_id += 1;
                let on = iso((issued_d + 1 + r.below(40) as i64).min(d1 + 20));
                pay.execute(params![
                    pay_id,
                    id,
                    on,
                    ore as f64 / 100.0,
                    r.pick(PAY_METHOD)
                ])
                .map_err(sq)?;
                st.payments += 1;
            }
        }
    }
    tx.commit().map_err(sq)?;
    conn.execute_batch(
        "CREATE INDEX inv_cust ON invoices(customer_id);
         CREATE INDEX line_inv ON invoice_lines(invoice_id);
         CREATE INDEX pay_inv ON payments(invoice_id);",
    )
    .map_err(sq)?;
    drop(conn);
    st.bytes = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    Ok(st)
}

/// The (customers, invoices, seed) a file was generated with.
pub fn generated_with(path: &Path) -> Result<(u64, u64, u64), String> {
    let c = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(sq)?;
    c.query_row(
        "SELECT customers, invoices, seed FROM bench_meta",
        [],
        |r| {
            Ok((
                r.get::<_, i64>(0)? as u64,
                r.get::<_, i64>(1)? as u64,
                r.get::<_, i64>(2)? as u64,
            ))
        },
    )
    .map_err(sq)
}

/// A keyed one-in-ten pick of the customers that are never invoiced.
pub fn never_invoiced(id: i64, seed: u64) -> bool {
    let mut r = Rng::new(seed ^ (id as u64).wrapping_mul(0xA24B_AED4_963E_E407));
    r.below(10) == 0
}

/// Bytes per customer measured on a generated SMALL dataset, scaled
/// linearly: (source DB, Data Shield dataset dir).
pub fn estimate_bytes(
    measured_customers: u64,
    source: u64,
    shield: u64,
    target: u64,
) -> (u64, u64) {
    let f = target as f64 / measured_customers.max(1) as f64;
    ((source as f64 * f) as u64, (shield as f64 * f) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpr_shaped_ids_fail_mod11() {
        let mut r = Rng::new(3);
        for _ in 0..2000 {
            let b = birth(&mut r);
            let c = synthetic_cpr(&mut r, b);
            assert!(!cpr_mod11_ok(&c), "a synthetic CPR passed modulus 11");
            assert!(saiife_shield::classify::checks::cpr(&c));
            // Serial digit 4 with YY 27..=36: born 2027..=2036.
            let yy: u32 = c[4..6].parse().unwrap();
            assert!((27..=36).contains(&yy) && &c[7..8] == "4", "{c}");
        }
    }

    #[test]
    fn civil_round_trip() {
        for d in [0i64, 19_000, 20_500, -1] {
            let (y, m, dd) = civil_from_days(d);
            assert_eq!(days_from_civil(y, m, dd), d);
        }
        assert_eq!(iso(days_from_civil(2024, 2, 29) + 1), "2024-03-01");
    }

    #[test]
    fn lists_are_disjoint_from_outsiders() {
        for o in OUTSIDERS {
            let (f, l) = o.split_once(' ').unwrap();
            assert!(!FIRST.contains(&f) && !LAST.contains(&l), "{o}");
        }
        for (_, nick) in NICKNAMES {
            assert!(!FIRST.contains(nick) && !MIDDLE.contains(nick), "{nick}");
        }
    }

    #[test]
    fn generation_is_deterministic() {
        let d = tempfile::tempdir().unwrap();
        let (a, b) = (d.path().join("a.sqlite"), d.path().join("b.sqlite"));
        let size = Size {
            customers: 300,
            invoices: 900,
        };
        generate(&a, size, 9).unwrap();
        generate(&b, size, 9).unwrap();
        let dump = |p: &Path| {
            let c = Connection::open(p).unwrap();
            let s: String = c
                .query_row(
                    "SELECT group_concat(first_name || last_name || cpr || city, '|') FROM customers",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            let t: f64 = c
                .query_row("SELECT SUM(total) FROM invoices", [], |r| r.get(0))
                .unwrap();
            (s, t.to_bits())
        };
        assert_eq!(dump(&a), dump(&b));
    }
}
