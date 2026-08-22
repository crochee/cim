//! Terminal output: aligned tables and pretty JSON.

use serde_json::Value;

/// Print rows as an aligned table. `columns` pairs a header with the
/// JSON key to extract; missing keys render as `-`.
pub fn print_table(columns: &[(&str, &str)], rows: &[Value]) {
    let headers: Vec<String> = columns
        .iter()
        .map(|(head, _)| (*head).to_string())
        .collect();
    let mut table: Vec<Vec<String>> = Vec::with_capacity(rows.len() + 1);
    table.push(headers);

    for row in rows {
        let cells = columns
            .iter()
            .map(|(_, key)| cell_text(&row[*key]))
            .collect();
        table.push(cells);
    }

    let widths: Vec<usize> = (0..columns.len())
        .map(|index| {
            table
                .iter()
                .map(|cells| cells[index].chars().count())
                .max()
                .unwrap_or(0)
        })
        .collect();

    for (row_index, cells) in table.iter().enumerate() {
        let mut line = String::new();
        for (index, cell) in cells.iter().enumerate() {
            if index > 0 {
                line.push_str("  ");
            }
            let pad = widths[index].saturating_sub(cell.chars().count());
            line.push_str(cell);
            // Right-pad every cell except the final column; headers and
            // rows share the same width computation.
            if index + 1 < cells.len() {
                line.push_str(&" ".repeat(pad));
            }
        }
        println!("{}", line.trim_end());
        if row_index == 0 {
            let separator: Vec<String> =
                widths.iter().map(|width| "-".repeat(*width)).collect();
            println!("{}", separator.join("  "));
        }
    }
}

fn cell_text(value: &Value) -> String {
    match value {
        Value::Null => "-".to_string(),
        Value::String(text) => text.clone(),
        Value::Bool(flag) => flag.to_string(),
        Value::Number(number) => number.to_string(),
        other => {
            serde_json::to_string(other).unwrap_or_else(|_| "-".to_string())
        }
    }
}

pub fn print_json(value: &Value) {
    match serde_json::to_string_pretty(value) {
        Ok(text) => println!("{text}"),
        Err(_) => println!("{value}"),
    }
}
