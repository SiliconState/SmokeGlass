//! The requests SmokeGlass builds itself must pass its own gate for any ordinary table, in both modes,
//! and must not contain the private values. A gate that blocks its own prompt protects nobody: the
//! user just cannot ask anything.

use smokeglass_core::{
    AirlockConfig, AirlockGate, CheckedEnvelope, EgressVerdict, LabelBook, LabelPolicy,
    ProfileConfig, RawTable, TableProfile, parse_csv, profile_workspace, prompts,
};

/// Names that are also words, schema terms, or parts of words in our prompts.
const FIRST: &[&str] = &[
    "Ana",
    "Tim",
    "Eli",
    "Ray",
    "Max",
    "Ian",
    "Mark",
    "Will",
    "Grace",
    "Rose",
    "Faith",
    "Chase",
    "Grant",
    "Summer",
    "Drew",
    "Frank",
    "Victor",
    "Ruth",
    "Dale",
    "Art",
    "Jean",
    "Sue",
    "Pat",
    "Rob",
    "Ann",
    "Min",
    "Sol",
    "Val",
    "Alice",
    "Bruno",
    "Carla",
    "Dmitri",
    "Jos\u{e9}",
    "Zo\u{eb}",
];
const LAST: &[&str] = &[
    "Case",
    "Price",
    "Page",
    "Field",
    "Banks",
    "Marks",
    "Read",
    "Code",
    "Long",
    "Short",
    "Little",
    "Street",
    "Law",
    "Post",
    "Best",
    "Day",
    "Rows",
    "Bond",
    "Cash",
    "Stamp",
    "Line",
    "Script",
    "Normal",
    "Table",
    "Singleton",
    "Parse",
    "Vance",
    "Henderson",
    "Okafor",
    "Lindqvist",
    "O'Brien",
    "Garc\u{ed}a",
    "Strict",
    "Offline",
    "Libby",
    "Standard",
    "Wordsworth",
    "Rights",
    "Coleman",
];
const HEADERS: &[&str] = &[
    "customer_name",
    "HomeTown",
    "price",
    "Unit Price",
    "marketing_spend",
    "caseId",
    "page_count",
    "grant_amount",
    "status",
    "notes",
    "estimate",
    "delivery_date",
    "annual_revenue",
    "Street",
    "code",
    "region",
    "line_total",
    "Product",
    "company",
    "email",
    "postal code",
    "engineeringTeam",
    "first_name",
    "last_name",
    "Gr\u{f6}\u{df}e",
    "contact",
    "owner",
    "visit",
    "department",
];
const WORDS: &[&str] = &[
    "Progress Tracker",
    "Summit",
    "Market",
    "Engine",
    "Standard Library",
    "Unit Price",
    "Home Town",
    "Harborview North",
    "Harborview",
    "In Progress",
    "Pending",
    "North",
    "Order",
    "Blue Widget",
    "Acme Inc.",
    "Case",
    "Markdown",
    "Normal",
    "(none)",
    "n/a",
    "Deliver",
    "Annual Review",
    "Sql",
    "Estimate",
    "Line",
    "Regional",
    "Engineering",
    "tier 2",
    "Schema",
    "Table Tennis",
    "Code Review",
];

const SEEDS: u64 = 60;

struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        usize::try_from((z ^ (z >> 31)) % n as u64).unwrap_or(0)
    }

    fn pick(&mut self, from: &[&'static str]) -> &'static str {
        from[self.below(from.len())]
    }
}

/// One cell of a column of the given kind.
fn cell(kind: usize, row: usize, r: &mut Random) -> String {
    let (y, m, d) = (1930 + r.below(96), 1 + r.below(12), 1 + r.below(28));
    let cents = r.below(100);
    match kind {
        0 => format!("{} {}", r.pick(FIRST), r.pick(LAST)),
        1 => r.pick(FIRST).to_owned(),
        2 => r.pick(LAST).to_owned(),
        3 => {
            let (first, last) = (r.pick(FIRST), r.pick(LAST));
            format!("{first}.{last}@{}.example", r.pick(LAST)).to_lowercase()
        }
        4 => r.pick(WORDS).to_owned(),
        5 => format!("{}", r.below(9000)),
        6 => format!("{}.{cents:02}", r.below(90_000)),
        7 => format!("\"${},{:03}.{cents:02}\"", 1 + r.below(99), r.below(1000)),
        8 => format!(
            "\"{} {:03},{cents:02} \u{20ac}\"",
            1 + r.below(9),
            r.below(1000)
        ),
        9 => format!("{y}-{m:02}-{d:02}"),
        10 => format!("{m:02}/{d:02}/{:02}", y % 100),
        11 => format!("{d:02}.{m:02}.{y}"),
        12 => format!("{}-{:04}", ["INV", "CASE", "ID", "SQL"][r.below(4)], row),
        13 => ["Yes", "No"][r.below(2)].to_owned(),
        14 => format!("{:05}", r.below(99_999)),
        15 => format!("\"{}, {}\"", r.pick(LAST), r.pick(FIRST)),
        16 => format!("\"{},{}\"", r.pick(LAST), r.pick(FIRST)).to_uppercase(),
        17 => format!("-{}.{cents:02}", r.below(90_000)),
        18 => format!(
            "\"{}.{:03},{cents:02} \u{20ac}\"",
            1 + r.below(99),
            r.below(1000)
        ),
        19 => format!("{}.{:03} \u{20ac}", 1 + r.below(99), r.below(1000)),
        20 => format!("{:04}", r.below(60)),
        21 => format!("{}", 2080 + r.below(25)),
        22 => format!("-{}", [1000, 2000, 5000, 10_000, 2025, 100_000][r.below(6)]),
        23 => format!("\"-${},000.00\"", [1, 2, 5, 10, 100][r.below(5)]),
        _ => ["abc", "row", "ema", "sch", "tab", "lit"][r.below(6)].to_owned(),
    }
}

fn table(r: &mut Random) -> Result<RawTable, String> {
    let columns = 2 + r.below(5);
    let kinds: Vec<usize> = (0..columns).map(|_| r.below(25)).collect();
    let mut csv = (0..columns)
        .map(|_| r.pick(HEADERS))
        .collect::<Vec<_>>()
        .join(",");
    for row in 0..(6 + r.below(300)) {
        let cells: Vec<String> = kinds.iter().map(|&k| cell(k, row, r)).collect();
        csv.push('\n');
        csv.push_str(&cells.join(","));
    }
    parse_csv(&csv).map_err(|e| e.to_string())
}

#[test]
fn requests_for_ordinary_tables_pass_their_own_gate() -> Result<(), String> {
    let mut failures = Vec::new();
    for seed in 0..SEEDS {
        let mut r = Random(seed);
        let raws: Vec<RawTable> = (0..1 + r.below(2))
            .map(|_| table(&mut r))
            .collect::<Result<_, _>>()?;
        let named: Vec<(&str, &RawTable)> = ["CustomerOrders.csv", "line_items.csv"]
            .into_iter()
            .zip(&raws)
            .collect();
        let mut book = LabelBook::default();
        let profiles = profile_workspace(
            &named,
            &ProfileConfig::default(),
            &LabelPolicy::default(),
            &mut book,
        );
        let pairs: Vec<(&RawTable, &TableProfile)> = raws.iter().zip(&profiles).collect();
        for min_token_len in [4, 3] {
            let config = AirlockConfig { min_token_len };
            let gate = AirlockGate::from_tables(&pairs, &config);
            let envelope =
                CheckedEnvelope::build(&profiles, &gate, 5, seed).map_err(|e| e.to_string())?;
            let row = &raws[0].rows[r.below(raws[0].rows.len())];
            let question = book.mask_text(
                &format!(
                    "Compare the totals for {} and then plot them",
                    row.join(" and ")
                ),
                &pairs,
                &config,
            );
            // Only the values are replaced, never the words between them.
            if question.matches(" and ").count() != row.len() || !question.ends_with("plot them") {
                failures.push(format!("seed {seed}: lost words in {question:?}"));
            }
            let request = [
                prompts::sql_system(),
                prompts::python_single_system(),
                prompts::python_workspace_system(),
                prompts::sql_user(
                    &question,
                    "- CustomerOrders.csv -> SQL table customerorders",
                    &envelope.pretty_json,
                ),
            ]
            .join("\n");
            // Surnames that are no ordinary words, so nothing excuses sending or missing them.
            let lower = request.to_lowercase();
            for name in raws.iter().flat_map(|t| t.rows.iter().flatten()) {
                let name = name.to_lowercase();
                if ["henderson", "okafor", "lindqvist"]
                    .iter()
                    .any(|n| name.ends_with(n))
                {
                    if lower.contains(&name) {
                        failures.push(format!("seed {seed}: sent {name}"));
                    }
                    if gate.inspect_outbound(&format!("call {name} now")) == EgressVerdict::Allow {
                        failures.push(format!("seed {seed}: did not catch {name}"));
                    }
                }
            }
            if let EgressVerdict::Block(leaks) = gate.inspect_outbound(&request) {
                let found: Vec<String> = leaks
                    .iter()
                    .map(|l| {
                        let end = l.byte_offset.saturating_add(l.token_len);
                        let text = request.to_lowercase();
                        let at = text.get(l.byte_offset.saturating_sub(12)..end + 12);
                        format!("{} {:?} {at:?}", l.column_name, l.encoding)
                    })
                    .collect();
                failures.push(format!(
                    "seed {seed} min {min_token_len}: {found:?} {question}"
                ));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} failures\n{}",
        failures.len(),
        failures.join("\n")
    );
    Ok(())
}

struct Workspace {
    raw: RawTable,
    profile: TableProfile,
    gate: AirlockGate,
    config: AirlockConfig,
    book: LabelBook,
}

fn workspace(csv: &str, min_token_len: usize) -> Result<Workspace, String> {
    let raw = parse_csv(csv).map_err(|e| e.to_string())?;
    let mut book = LabelBook::default();
    let profile = profile_workspace(
        &[("t.csv", &raw)],
        &ProfileConfig::default(),
        &LabelPolicy::default(),
        &mut book,
    )
    .pop()
    .ok_or("no profile")?;
    let config = AirlockConfig { min_token_len };
    let gate = AirlockGate::from_table(&raw, &profile, &config);
    Ok(Workspace {
        raw,
        profile,
        gate,
        config,
        book,
    })
}

impl Workspace {
    fn mask(&mut self, text: &str) -> String {
        let tables = [(&self.raw, &self.profile)];
        self.book.mask_text(text, &tables, &self.config)
    }

    fn allows(&self, text: &str) -> bool {
        self.gate.inspect_outbound(text) == EgressVerdict::Allow
    }
}

#[test]
fn a_date_in_a_question_does_not_swallow_the_words_after_it() -> Result<(), String> {
    let mut w = workspace(
        "order_date,region\n2024-01-15,North\n2024-02-20 08:30:00,South\n2024-03-11,North\n",
        4,
    )?;
    assert_eq!(
        w.mask("Orders after 2024-01-15 by region, then 5 more"),
        "Orders after SG_ORDER_DATE_1 by region, then 5 more"
    );
    assert_eq!(
        w.mask("Was 2024-02-20 08:30:00 busy?"),
        "Was SG_ORDER_DATE_2 busy?"
    );
    Ok(())
}

#[test]
fn a_positive_amount_does_not_become_the_negative_cell() -> Result<(), String> {
    let csv =
        "id,amount\n1,\"-$1,812.50\"\n2,$22.10\n3,\"($9,433.25)\"\n4,$71.00\n5,\"$8,100.75\"\n";
    let mut w = workspace(csv, 4)?;
    assert_eq!(w.mask("rows over $1,812.50"), "rows over SG_AMOUNT_1");
    assert_eq!(w.mask("rows over 9433.25"), "rows over SG_AMOUNT_2");
    assert_eq!(w.mask("the row of -$1,812.50"), "the row of SG_AMOUNT_3");
    let values: Vec<&str> = w.book.labels().iter().map(|l| l.value.as_str()).collect();
    assert_eq!(values, ["$1,812.50", "$9,433.25", "-$1,812.50"]);
    Ok(())
}

#[test]
fn words_that_hide_in_our_own_text_are_still_caught_on_their_own() -> Result<(), String> {
    // `Ana` is in "analytics", `Market` in the header, `Engine` in the label `Engineering`.
    for min_token_len in [3, 4] {
        let w = workspace(
            "nickname,marketing_spend\nAna,1\nMarket,2\nEngine,3\nAvocet,4\nQuill,5\n",
            min_token_len,
        )?;
        for text in ["data analytics", "marketing_spend", "Engineering"] {
            assert!(w.allows(text), "{text}");
        }
        for text in [
            "ask Ana",
            "the Market row",
            "the ENGINE row",
            "the avocet",
            "(quill)",
        ] {
            assert!(!w.allows(text), "{text}");
        }
    }
    Ok(())
}

#[test]
fn a_value_is_caught_without_its_closing_punctuation() -> Result<(), String> {
    let w = workspace(
        "id,note\n1,Referred for chemotherapy.\n2,\"\"\"Moved to Lisbon!\"\"\"\n3,Pending...\n",
        4,
    )?;
    assert!(!w.allows("someone was referred for chemotherapy last week"));
    assert!(!w.allows("who moved to Lisbon?"));
    assert!(w.allows("which ones are pending?"));
    Ok(())
}

#[test]
fn a_full_name_is_recognized_in_every_order() -> Result<(), String> {
    // No word of these names is long enough to be guarded by itself.
    let mut w = workspace(
        "employee,salary\n\"Lee, Amy\",61250\n\"NG,TOM\",58310\nWei Wu,72940\n\"Roy, Ana Eva\",66420\n\"Kim, Jo Ann\",59875\n\"Kim, Jo Beth\",59880\n",
        4,
    )?;
    for (asked, cell) in [
        ("Amy Lee", "Lee, Amy"),
        ("amy lee", "Lee, Amy"),
        ("Lee,Amy", "Lee, Amy"),
        ("Tom Ng", "NG,TOM"),
        ("Ng, Tom", "NG,TOM"),
        ("Wu, Wei", "Wei Wu"),
        ("Wu Wei", "Wei Wu"),
        ("Ana Eva Roy", "Roy, Ana Eva"),
        ("Ana Roy", "Roy, Ana Eva"),
        ("Roy, Ana", "Roy, Ana Eva"),
    ] {
        let question = format!("What does {asked} earn?");
        assert!(!w.allows(&question), "{question}");
        let masked = w.mask(&question);
        assert!(w.allows(&masked), "{masked}");
        assert_eq!(
            w.book.unmask_text(&masked),
            format!("What does {cell} earn?")
        );
    }
    // Two people fit, so neither is picked, and the gate still stops the question.
    let question = "What does Jo Kim earn?";
    assert_eq!(w.mask(question), question);
    assert!(!w.allows(question));
    for text in ["Samy Leeds", "a flea, my lee side", "tom nguyen"] {
        assert!(w.allows(text), "{text}");
    }

    // A cell that says exactly this wins over another person's name in reverse.
    let mut w = workspace("employee,salary\nZhang Wei,1\nWei Zhang,2\n", 4)?;
    let masked = w.mask("Ask Wei Zhang");
    assert_eq!(w.book.unmask_text(&masked), "Ask Wei Zhang");
    Ok(())
}

#[test]
fn names_without_a_space_after_the_comma_are_guarded_word_by_word() -> Result<(), String> {
    let csv = "seen_by,ward\n\"WHITFIELD,DANA\",A\n\"HENDERSON,ALICE M\",A\n\"OKAFOR,SAMUEL\",B\n";
    let w = workspace(csv, 4)?;
    for text in ["Dana Whitfield", "whitfield", "Alice Henderson", "Samuel"] {
        assert!(!w.allows(text), "{text}");
    }
    Ok(())
}

#[test]
fn letterhead_outside_the_table_does_not_block_its_headers() -> Result<(), String> {
    let w = workspace("account,balance\nX-1177,20\nX-1178,30\n", 4)?;
    let gate = w.gate.clone().with_context_cells(
        "pdf",
        &["Account Summary", "Opening Balance", "Jane Whitfield"].map(str::to_owned),
        &[(&w.raw, &w.profile)],
        &w.config,
    );
    let verdict = gate.inspect_outbound("columns: account, balance");
    assert_eq!(verdict, EgressVerdict::Allow);
    let verdict = gate.inspect_outbound("a statement for Jane Whitfield");
    assert_ne!(verdict, EgressVerdict::Allow);
    Ok(())
}

#[test]
fn two_digit_years_get_sample_dates_even_when_every_day_is_taken() -> Result<(), String> {
    let mut csv = String::from("visit_date,score\n");
    for (year, month) in (50..60).flat_map(|y| (1..13).map(move |m| (y, m))) {
        for day in 1..29 {
            csv.push_str(&format!("{month:02}/{day:02}/{year},7\n"));
        }
    }
    let w = workspace(&csv, 4)?;
    let envelope = CheckedEnvelope::build(std::slice::from_ref(&w.profile), &w.gate, 5, 42)
        .map_err(|e| e.to_string())?;
    assert_eq!(envelope.verdict, EgressVerdict::Allow);
    Ok(())
}
