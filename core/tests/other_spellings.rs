//! A private value is rarely typed the way the file spells it. These are the spellings that got past
//! the gate or the masking at some point: amounts without their sign, numbers with a decimal comma,
//! names with the apostrophe a phone types, and names in the other order.

use smokeglass_core::{
    AirlockConfig, AirlockGate, CheckedEnvelope, EgressVerdict, LabelBook, LabelPolicy,
    ProfileConfig, RawTable, TableProfile, find_records, parse_csv, parse_delimited,
    profile_workspace,
};

struct Workspace {
    raw: RawTable,
    profile: TableProfile,
    gate: AirlockGate,
    book: LabelBook,
}

impl Workspace {
    fn new(raw: RawTable) -> Result<Self, String> {
        let mut book = LabelBook::default();
        let profile = profile_workspace(
            &[("t.csv", &raw)],
            &ProfileConfig::default(),
            &LabelPolicy::default(),
            &mut book,
        )
        .pop()
        .ok_or("no profile")?;
        let gate = AirlockGate::from_table(&raw, &profile, &AirlockConfig::default());
        Ok(Self {
            raw,
            profile,
            gate,
            book,
        })
    }

    fn csv(text: &str) -> Result<Self, String> {
        Self::new(parse_csv(text).map_err(|e| e.to_string())?)
    }

    fn semicolons(text: &str) -> Result<Self, String> {
        Self::new(parse_delimited(text, ';').map_err(|e| e.to_string())?)
    }

    fn blocks(&self, text: &str) -> bool {
        self.gate.inspect_outbound(text) != EgressVerdict::Allow
    }

    fn mask(&mut self, text: &str) -> String {
        let pairs = [(&self.raw, &self.profile)];
        self.book.mask_text(text, &pairs, &AirlockConfig::default())
    }

    fn envelope_passes(&self) -> Result<bool, String> {
        let built = CheckedEnvelope::build(std::slice::from_ref(&self.profile), &self.gate, 5, 42)
            .map_err(|e| e.to_string())?;
        Ok(built.verdict == EgressVerdict::Allow)
    }
}

#[test]
fn an_amount_is_recognized_whatever_its_sign() -> Result<(), String> {
    let mut w = Workspace::csv(
        "account,balance\nAcme Holdings,-1812.50\nBorealis Group,2914.75\nCinder Works,-48200\n\
         Delta Freight,733.10\nEcho Parts,-615.25\nFoxglove Labs,90210.40\n",
    )?;
    for text in [
        "who owes 1812.50?",
        "who owes -1812.50?",
        "who owes $1,812.5?",
        "a debt of (1,812.50)",
        "more than 48200",
        "more than 48,200",
        "x = -2914.75",
    ] {
        assert!(w.blocks(text), "{text}");
        let masked = w.mask(text);
        assert!(!w.blocks(&masked), "{text} -> {masked}");
    }
    // The coarse bounds are in every envelope, and they have a sign too.
    assert!(w.envelope_passes()?);
    assert!(!w.blocks("balance between -50000.0 and 95000.0"));

    // Round refunds are as ordinary as round payments: `1000` is in the row count `100..1000`.
    let mut csv = String::from("customer,adjustment\n");
    for i in 0..120 {
        let amount = [
            "-$1,000.00",
            "-$2,000.00",
            "($10,000.00)",
            "$12.75",
            "-$2,025.00",
        ][i % 5];
        csv.push_str(&format!("Customer {i},\"{amount}\"\n"));
    }
    let w = Workspace::csv(&csv)?;
    assert!(w.envelope_passes()?);
    for text in ["rows: 100..1000", "top 1000 of 10000 in 2025", "LIMIT 2000"] {
        assert!(!w.blocks(text), "{text}");
    }
    Ok(())
}

#[test]
fn numbers_with_a_decimal_comma_are_read_as_their_column_writes_them() -> Result<(), String> {
    let amounts = [
        "1.234,56 \u{20ac}",
        "12,50 \u{20ac}",
        "6.000 \u{20ac}",
        "48.200 \u{20ac}",
        "7.310,00 \u{20ac}",
        "915,25 \u{20ac}",
        "33.000 \u{20ac}",
    ];
    let mut csv = String::from("kunde;betrag\n");
    for (i, amount) in amounts.iter().enumerate() {
        csv.push_str(&format!("Kunde {i};{amount}\n"));
    }
    let mut w = Workspace::semicolons(&csv)?;
    let betrag = &w.profile.columns[1];
    assert_eq!(betrag.format_hint.as_deref(), Some("9.999,99 \u{20ac}"));
    // `48.200 €` is the largest amount, not 48.2.
    assert_eq!(
        (betrag.coarse_min, betrag.coarse_max),
        (Some(10.0), Some(50_000.0))
    );
    for text in [
        "mehr als 48200",
        "mehr als 48.200",
        "mehr als 48,200",
        "mehr als 1234.56",
        "mehr als 1.234,56",
        "mehr als 1234,56",
        "genau 7.310",
        "genau 7310",
        "33000 Euro",
        "33 000 Euro",
        "zwischen 12,5 und 915,25",
    ] {
        assert!(w.blocks(text), "{text}");
        let masked = w.mask(text);
        assert!(masked.contains("SG_BETRAG_"), "{text} -> {masked}");
        assert!(!w.blocks(&masked), "{text} -> {masked}");
    }
    assert!(w.envelope_passes()?);
    // Not every dot or comma between digits makes a number.
    for text in [
        "Version 1.2.3",
        "am 12.05.2021",
        "Seiten 3, 4 und 5",
        "IP 10.0.0.12",
    ] {
        assert!(!w.blocks(text), "{text}");
    }

    // Whole euros with a dot are thousands, as the browser's SQL engine reads them.
    let mut csv = String::from("kunde;betrag\n");
    for (i, amount) in ["1.234", "6.000", "48.200", "7.310", "915", "33.000"]
        .iter()
        .enumerate()
    {
        csv.push_str(&format!("Kunde {i};{amount} \u{20ac}\n"));
    }
    let w = Workspace::semicolons(&csv)?;
    let betrag = &w.profile.columns[1];
    assert_eq!(betrag.format_hint.as_deref(), Some("9.999 \u{20ac}"));
    assert_eq!(betrag.coarse_max, Some(50_000.0));
    assert!(w.blocks("mehr als 48200"));

    // A file with decimal points keeps its one reading: `48.2` is not 48200 there.
    let mut w = Workspace::csv("item,price\nA,48200\nB,1812.50\nC,733.10\nD,615.25\nE,90.40\n")?;
    assert!(!w.blocks("48.200"));
    assert_eq!(w.mask("about 48.200 of them"), "about 48.200 of them");
    Ok(())
}

#[test]
fn names_are_recognized_with_typographic_punctuation() -> Result<(), String> {
    let mut w = Workspace::csv(
        "name,amount\nBob O'Brien,1\nAnn D'Souza,2\nTim O'Neil,3\nSue O'Hara,4\nJoe Mc-Kay,5\n\
         Ray Smith-Jones,6\n",
    )?;
    for (text, masked) in [
        ("ask O\u{2019}Brien", "ask SG_NAME_PART_1"),
        ("ask Bob O\u{2019}Brien", "ask SG_NAME_1"),
        ("ask Bob\u{a0}O'Brien", "ask SG_NAME_1"),
        ("Smith\u{2013}Jones called", "SG_NAME_PART_2 called"),
        ("Smith\u{2011}Jones called", "SG_NAME_PART_2 called"),
    ] {
        assert!(w.blocks(text), "{text}");
        assert_eq!(w.mask(text), masked);
    }
    let pairs = [(&w.raw, &w.profile)];
    let found = find_records(
        &pairs,
        "note for Bob O\u{2019}Brien",
        &AirlockConfig::default(),
    );
    assert_eq!(found.len(), 1);
    assert!(!w.blocks("a dash \u{2014} and \u{201c}quotes\u{201d} alone are nothing"));
    Ok(())
}

#[test]
fn a_name_is_guarded_the_same_whichever_row_spells_it_first() -> Result<(), String> {
    let rest = "Tom Ng,50000\nBo Li,40000\nKai Wu,41000\nJoe Xi,42000\n";
    let alone = Workspace::csv(&format!("employee,salary\nAmy Lee,70000\n{rest}"))?;
    let after_the_other_order = Workspace::csv(&format!(
        "employee,salary\n\"Lee, Amy\",61250\nAmy Lee,70000\n{rest}"
    ))?;
    // Another row's `Lee, Amy` used to turn `Amy Lee` into a whole-words-only value.
    for text in ["user amylee logged in", "A m y L e e", "xAmy Leex"] {
        assert!(alone.blocks(text), "{text}");
        assert!(after_the_other_order.blocks(text), "{text}");
    }
    Ok(())
}

#[test]
fn a_value_inside_a_range_bound_is_guarded_where_it_stands_alone() -> Result<(), String> {
    // Each of these tables used to be sealed for good: the envelope prints the bound `1500000.0`,
    // which contains the salary `150000`, and `-10000.0` contains the refund `-1000`.
    for (csv, private, bound) in [
        (
            "employee,salary\nAnn Vale,150000\nBo Reed,95000\nCy Dunn,120000\nDi Marsh,88000\n\
             Ed Voss,1200000\nFay Lund,101500\n",
            "150000",
            "1500000.0",
        ),
        (
            "home,price\nElm 1,500000\nOak 2,420000\nAsh 3,1300000\nFir 4,615000\nYew 5,389900\n",
            "500000",
            "1500000.0",
        ),
        (
            "item,delta\nA1,-100\nB2,-250\nC3,-999\nD4,40\nE5,310\nF6,-730\n",
            "-730",
            "-1000.0",
        ),
        (
            "item,note,refund\nA1,x,-12345\nB2,y,-14500\nC3,-1000,-13999\nD4,z,-12001\n\
             E5,w,-13050\nF6,v,-14999\n",
            "-12345",
            "-10000.0",
        ),
    ] {
        let w = Workspace::csv(csv)?;
        assert!(w.envelope_passes()?, "{bound}");
        assert!(!w.blocks(&format!("\"coarse_max\": {bound}")), "{bound}");
        assert!(
            w.blocks(&format!("the value is {private}, right?")),
            "{private}"
        );
    }
    Ok(())
}

#[test]
fn codes_and_prices_that_look_like_our_own_samples_do_not_block_the_envelope() -> Result<(), String>
{
    // Store numbers that used to be found inside `SYNTH_ID_0002`.
    let mut csv = String::from("store_id,manager\n");
    for i in 1..=40 {
        csv.push_str(&format!("{i:04},Manager {i}\n"));
    }
    let w = Workspace::csv(&csv)?;
    assert!(w.envelope_passes()?);
    assert!(w.blocks("store 0002"));

    // Prices that are written exactly like the format hint of their column.
    for (before, after) in [("$", ",999.99"), ("", ".999 \u{20ac}")] {
        let mut csv = String::from("item;price\n");
        for i in 1..=9 {
            csv.push_str(&format!("Item {i};{before}{i}{after}\n"));
        }
        let w = Workspace::semicolons(&csv)?;
        let hint = format!("{before}9{after}");
        assert_eq!(w.profile.columns[1].format_hint.as_deref(), Some(&*hint));
        assert!(w.envelope_passes()?, "{hint}");
        assert!(w.blocks(&format!("it costs {before}4{after}")), "{hint}");
    }
    Ok(())
}
