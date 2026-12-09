//! Builds the outbound envelope and checks it against the Airlock before anyone else sees it. Shared
//! by the CLI, the MCP server, and the browser app.

use crate::airlock::{AirlockGate, EgressVerdict};
use crate::profile::{
    ENVELOPE_SCHEMA, FrostedEnvelope, TableProfile, WORKSPACE_ENVELOPE_SCHEMA, WorkspaceEnvelope,
};
use crate::synth::{SyntheticTable, generate_synthetic_table, use_safe_samples};

const RANDOM_ATTEMPTS: u64 = 16;

/// The outbound description of the tables, checked against the gate.
#[derive(Debug, Clone)]
pub struct CheckedEnvelope {
    pub tables: Vec<FrostedEnvelope>,
    /// Present when there are two or more tables.
    pub workspace: Option<WorkspaceEnvelope>,
    pub pretty_json: String,
    pub verdict: EgressVerdict,
}

impl CheckedEnvelope {
    /// Describe `profiles` with `rows` sample rows per table. A random sample value can collide with a
    /// real cell, so this tries 16 seeds, then `use_safe_samples`, and at last no sample rows at all:
    /// a schema without examples is still better than a table nobody can ask about.
    pub fn build(
        profiles: &[TableProfile],
        gate: &AirlockGate,
        rows: usize,
        seed: u64,
    ) -> Result<Self, serde_json::Error> {
        let mut attempt = 0u64;
        loop {
            let base = seed.wrapping_add(attempt.wrapping_mul(104_729));
            let sample_rows = if attempt > RANDOM_ATTEMPTS { 0 } else { rows };
            let samples: Vec<SyntheticTable> = profiles
                .iter()
                .enumerate()
                .map(|(idx, profile)| {
                    let table_seed = base.wrapping_add((idx as u64).wrapping_mul(1_000_003));
                    let mut table = generate_synthetic_table(profile, sample_rows, table_seed);
                    if attempt == RANDOM_ATTEMPTS {
                        use_safe_samples(&mut table, profile);
                    }
                    table
                })
                .collect();
            let tables: Vec<FrostedEnvelope> = profiles
                .iter()
                .zip(&samples)
                .map(|(p, s)| FrostedEnvelope::from_profile(p, s))
                .collect();
            let workspace = (tables.len() > 1).then(|| {
                let pairs: Vec<_> = profiles.iter().zip(&samples).collect();
                WorkspaceEnvelope::from_profiles(&pairs)
            });
            let pretty_json = match (&workspace, tables.first()) {
                (Some(ws), _) => ws.to_json_pretty()?,
                (None, Some(table)) => table.to_json_pretty()?,
                (None, None) => String::new(),
            };
            let verdict = gate.inspect_outbound(&pretty_json);
            attempt += 1;
            if verdict == EgressVerdict::Allow || sample_rows == 0 {
                return Ok(Self {
                    tables,
                    workspace,
                    pretty_json,
                    verdict,
                });
            }
        }
    }

    #[must_use]
    pub fn schema(&self) -> &'static str {
        if self.workspace.is_some() {
            WORKSPACE_ENVELOPE_SCHEMA
        } else {
            ENVELOPE_SCHEMA
        }
    }

    pub fn compact_json(&self) -> Result<String, serde_json::Error> {
        match (&self.workspace, self.tables.first()) {
            (Some(ws), _) => ws.to_json_compact(),
            (None, Some(table)) => table.to_json_compact(),
            (None, None) => Ok(String::new()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::airlock::AirlockConfig;
    use crate::profile::{ProfileConfig, RawTable, profile_table};
    use crate::synth::SyntheticValue;

    /// A column that holds every number of its range, so every random sample number is a real cell.
    fn dense(render: impl Fn(u32) -> String) -> (RawTable, TableProfile) {
        let raw = RawTable {
            headers: vec!["reading".to_owned()],
            rows: (0..9000u32).map(|n| vec![render(1000 + n)]).collect(),
        };
        let profile = profile_table("readings.csv", &raw, &ProfileConfig::default());
        (raw, profile)
    }

    #[test]
    fn a_full_numeric_range_still_gets_a_clean_envelope() -> Result<(), serde_json::Error> {
        for render in [
            (|n| format!("{n}")) as fn(u32) -> String,
            |n| format!("{}.{:02}", n / 100, n % 100),
            |n| format!("${}.{:02}", n / 100, n % 100),
        ] {
            let (raw, profile) = dense(render);
            let gate = AirlockGate::from_table(&raw, &profile, &AirlockConfig::default());
            let random = generate_synthetic_table(&profile, 4, 42);
            let unchecked = FrostedEnvelope::from_profile(&profile, &random).to_json_pretty()?;
            assert_ne!(
                gate.inspect_outbound(&unchecked),
                EgressVerdict::Allow,
                "{unchecked}"
            );

            let built = CheckedEnvelope::build(std::slice::from_ref(&profile), &gate, 4, 42)?;
            assert_eq!(built.verdict, EgressVerdict::Allow, "{}", built.pretty_json);
            assert_eq!(built.schema(), ENVELOPE_SCHEMA);
        }
        Ok(())
    }

    #[test]
    fn when_even_safe_samples_collide_the_envelope_goes_without_sample_rows()
    -> Result<(), serde_json::Error> {
        // Badge numbers cover every year that sample dates use, and `500` is in `$1,500.00`, the
        // upper bound of the fees as the column writes it.
        let mut rows: Vec<Vec<String>> = (0..40u32)
            .map(|n| {
                let badge = 2080 + n % 20;
                let day = 1 + n % 28;
                vec![
                    badge.to_string(),
                    format!("2019-03-{day:02}"),
                    format!("$1,{:03}.25", 10 + n * 11),
                ]
            })
            .collect();
        rows[7][0] = "500".to_owned();
        let raw = RawTable {
            headers: ["badge_id", "visit", "fee"].map(str::to_owned).to_vec(),
            rows,
        };
        let profile = profile_table("visits.csv", &raw, &ProfileConfig::default());
        let strict = AirlockConfig { min_token_len: 3 };
        let gate = AirlockGate::from_table(&raw, &profile, &strict);

        let mut safe = generate_synthetic_table(&profile, 4, 42);
        use_safe_samples(&mut safe, &profile);
        let with_safe = FrostedEnvelope::from_profile(&profile, &safe).to_json_pretty()?;
        assert!(with_safe.contains("$1,500.00"), "{with_safe}");
        assert_ne!(gate.inspect_outbound(&with_safe), EgressVerdict::Allow);

        let built = CheckedEnvelope::build(std::slice::from_ref(&profile), &gate, 4, 42)?;
        assert_eq!(built.verdict, EgressVerdict::Allow, "{}", built.pretty_json);
        assert!(built.tables[0].synthetic_rows.is_empty());
        assert!(built.pretty_json.contains("\"format_hint\": \"$9,999.99\""));
        Ok(())
    }

    #[test]
    fn snapped_samples_show_only_the_bounds_in_the_column_format() {
        let (_, profile) = dense(|n| format!("${},{:03}.00", n / 1000, n % 1000));
        let mut table = generate_synthetic_table(&profile, 2, 42);
        use_safe_samples(&mut table, &profile);
        let col = &profile.columns[0];
        let shown: Vec<f64> = table
            .rows
            .iter()
            .filter_map(|r| match &r.cells[0].1 {
                SyntheticValue::Text(t) => crate::formats::numeric_cell_value(t),
                _ => None,
            })
            .collect();
        assert_eq!(
            shown.iter().copied().map(Some).collect::<Vec<_>>(),
            [col.coarse_min, col.coarse_max]
        );
    }
}
