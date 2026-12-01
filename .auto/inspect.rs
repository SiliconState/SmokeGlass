use std::hint::black_box;
use std::time::Instant;

use smokeglass_core::{
    AirlockConfig, AirlockGate, EgressVerdict, MatchEncoding, ProfileConfig, RawTable,
    profile_table,
};

const ROWS: usize = 20_000;
const SAMPLES: usize = 15;
const PASSES: usize = 2;
const CLEAN: &str = concat!(
    r#"{"model":"analytics","messages":[{"role":"user","content":"#,
    r#"Summarize the count and average charge by reporting period. "#,
    r#"Use read-only SQL and return a short explanation. "#,
    r#"Columns: record_ref, charge, memo. Skip blank entries. "#,
    r#"Show the largest average first and label the result clearly."}]}"#,
);
const BLOCK: &str = concat!(
    r#"{"model":"analytics","messages":[{"role":"user","content":"#,
    r#"Analyze totals by month. Compare notes with the prior request. "#,
    r#"Local reference: WFJRNzQ4cHZ4. Return the summary only."}]}"#,
);

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut rows: Vec<_> = (0..ROWS)
        .map(|i| {
            let label = if i % 7 == 0 { "révision" } else { "review" };
            vec![
                format!("SG-Z{:08X}", (i as u32).wrapping_mul(0x9e37_79b9)),
                format!("{}.{:02}", 743 + i * 3, (i * 11) % 100),
                format!("{label} batch {} remarks", i * 19),
            ]
        })
        .collect();
    // Synthetic sentinel; BLOCK contains exactly its independently encoded Base64 form.
    rows.push(vec!["XRQ748pvx".into(), String::new(), String::new()]);
    let table = RawTable::from_parts(
        vec!["record_ref".into(), "charge".into(), "memo".into()],
        rows,
    )?;
    let profile = profile_table("synthetic.csv", &table, &ProfileConfig::default());
    let gate = AirlockGate::from_table(&table, &profile, &AirlockConfig::default());
    let count = gate.indexed_token_count();
    assert!(count >= ROWS * 2 && !gate.is_unprotected());
    assert_eq!(gate.inspect_outbound(CLEAN), EgressVerdict::Allow);
    let EgressVerdict::Block(matches) = gate.inspect_outbound(BLOCK) else {
        return Err("Base64 positive control unexpectedly allowed".into());
    };
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].column_index, 0);
    assert_eq!(matches[0].encoding, MatchEncoding::Base64Standard);
    assert_eq!(matches[0].token_len, "XRQ748pvx".len());

    let mut samples = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        let start = Instant::now();
        for _ in 0..PASSES {
            for payload in [CLEAN, BLOCK] {
                black_box(gate.inspect_outbound(black_box(payload)));
            }
        }
        samples.push(start.elapsed().as_secs_f64() * 1000.0 / (2 * PASSES) as f64);
    }
    samples.sort_unstable_by(f64::total_cmp);
    println!(
        "Indexed {count} tokens; {SAMPLES} samples of {} scans",
        2 * PASSES
    );
    println!("METRIC inspect_ms={:.6}", samples[SAMPLES / 2]);
    println!("METRIC inspect_p25_ms={:.6}", samples[SAMPLES / 4]);
    println!("METRIC inspect_p75_ms={:.6}", samples[3 * SAMPLES / 4]);
    Ok(())
}
