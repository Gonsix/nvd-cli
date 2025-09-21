/* CLI tool that query NVD (National Vulnerability Database) to check for vulnerabilities in an software package */
use clap::Parser;
use reqwest::{blocking::Client, header::HeaderMap};

#[derive(Parser, Debug)]
struct Args {
    #[clap(short, long)]
    package: String,

    #[arg(short, long)]
    version: String,
}

const NVD_API_KEY: &str = "d";
const NVD_API_URL: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0";

fn main() {
    let args = Args::parse();
    println!("🔍 Scanning {} {}", args.package, args.version);

    let resp = search_cves(args.package, args.version);
    parse_cves(resp);
}

fn search_cves(package: String, version: String) -> reqwest::blocking::Response {
    let headers = HeaderMap::new(); // 空のヘッダーを用意
    let query = format!("{package} {version}");
    let params = [
        ("keywordSearch", query),
        ("resultsPerPage", "10".to_string()),
    ];

    let client = Client::new();

    let response = client
        .get(NVD_API_URL)
        .headers(headers)
        .query(&params)
        .send()
        .expect("Failed to send request");

    if response.status().is_success() {
        response
    } else {
        panic!(
            "API Error: {} - {}",
            response.status(),
            response.text().unwrap_or_default()
        );
    }
}

use reqwest::blocking::Response;
use serde_json::Value;

pub fn parse_cves(response: Response) {
    // 1) レスポンスを文字列→JSONに
    let text = match response.text() {
        Ok(t) => t,
        Err(e) => {
            eprintln!("[!] Failed to read response body: {e}");
            return;
        }
    };

    let v: Value = match serde_json::from_str(&text) {
        Ok(json) => json,
        Err(e) => {
            eprintln!("[!] Invalid JSON: {e}");
            // デバッグ用に先頭だけ出す
            eprintln!(
                "    Snippet: {}",
                text.chars().take(200).collect::<String>()
            );
            return;
        }
    };

    // 2) "vulnerabilities"
    //    記述方法について　1. let-else構文を使用している v["vulnerabilities"][0..last]の部分の参照を変数としてvulnsに格納
    let Some(vulns) = v.get("vulnerabilities").and_then(|x| x.as_array()) else {
        println!("🎯 No CVEs found");
        return;
    };

    if vulns.is_empty() {
        println!("🎯 No CVEs found");
        return;
    }

    /*　各CVEから詳細の情報を取り出す */
    for item in vulns {
        let cve = item.get("cve").unwrap_or(&Value::Null);

        // --- 基本情報 ---
        let id = cve
            .get("id")
            .and_then(|x| x.as_str())
            .unwrap_or("<unknown>");

        let published = cve
            .get("published")
            .and_then(|x| x.as_str())
            .unwrap_or("---------------");
        let last_modified = cve
            .get("lastModified")
            .and_then(|x| x.as_str())
            .unwrap_or("---------------");

        // --- 説明（英語優先、なければ先頭）---
        let description = cve
            .get("descriptions")
            .and_then(|x| x.as_array())
            .and_then(|arr| {
                // lang == "en" を優先
                arr.iter()
                    .find(|d| d.get("lang").and_then(|l| l.as_str()) == Some("en"))
                    .or_else(|| arr.first())
                    .and_then(|d| d.get("value").and_then(|v| v.as_str()))
            })
            .unwrap_or("")
            .trim();

        // --- 深刻度とスコア（v3.1 → v3.0 → v2 の順にフォールバック）---
        let (severity, score) = extract_severity_and_score(cve);

        // --- 参照URL（あれば先頭だけ）---
        let first_ref = cve
            .get("references")
            .and_then(|x| x.as_array())
            .and_then(|arr| {
                arr.iter()
                    .find_map(|r| r.get("url").and_then(|u| u.as_str()))
                    .or_else(|| {
                        arr.first()
                            .and_then(|r| r.get("url").and_then(|u| u.as_str()))
                    })
            })
            .unwrap_or("");

        // 出力（必要に応じて整形して保存や返却に変えてください）
        println!("------------------⚠️---------------------");
        println!("ID           : {id}");
        println!("Published    : {published}");
        println!("LastModified : {last_modified}");
        if let Some(severity) = severity {
            println!("Severity     : {severity}");
        }
        if let Some(score) = score {
            println!("BaseScore    : {score}");
        }
        if !description.is_empty() {
            // 長過ぎる場合は短縮
            let short = if description.len() > 200 {
                format!("{}…", &description[..200])
            } else {
                description.to_string()
            };
            println!("Description  : {short}");
        }
        if !first_ref.is_empty() {
            println!("Ref (first)  : {first_ref}");
        }
    }
}

/// metrics から深刻度・スコアを安全に取り出す（v3.1 → v3.0 → v2 の順）
fn extract_severity_and_score(cve: &Value) -> (Option<String>, Option<f64>) {
    let metrics = cve.get("metrics").unwrap_or(&Value::Null);

    // helper: v3.x 系
    let from_v3 = |key: &str| -> (Option<String>, Option<f64>) {
        let arr = metrics.get(key).and_then(|x| x.as_array());
        if let Some(list) = arr {
            if let Some(first) = list.first() {
                let data = first.get("cvssData").unwrap_or(&Value::Null);
                let sev = data
                    .get("baseSeverity")
                    .and_then(|x| x.as_str())
                    .map(|s| s.to_string());
                let score = data.get("baseScore").and_then(|x| x.as_f64());
                if sev.is_some() || score.is_some() {
                    return (sev, score);
                }
            }
        }
        (None, None)
    };

    // 1) v3.1
    let (sev, score) = from_v3("cvssMetricV31");
    if sev.is_some() || score.is_some() {
        return (sev, score);
    }

    // 2) v3.0
    let (sev, score) = from_v3("cvssMetricV30");
    if sev.is_some() || score.is_some() {
        return (sev, score);
    }

    // 3) v2
    if let Some(list) = metrics.get("cvssMetricV2").and_then(|x| x.as_array()) {
        if let Some(first) = list.first() {
            // v2 は baseSeverity が無いことがあるため、severity は None になる可能性がある
            let sev = first
                .get("baseSeverity")
                .and_then(|x| x.as_str())
                .map(|s| s.to_string());
            let score = first
                .get("cvssData")
                .and_then(|d| d.get("baseScore"))
                .and_then(|x| x.as_f64())
                // 実装によっては cvssData ではなく直下に baseScore があるケースも
                .or_else(|| first.get("baseScore").and_then(|x| x.as_f64()));
            if sev.is_some() || score.is_some() {
                return (sev, score);
            }
        }
    }

    (None, None)
}
