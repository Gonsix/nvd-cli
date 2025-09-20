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

struct NVDReqestParams {
    package: String,
    version: String,
}

const NVD_API_KEY: &str = "d";
const NVD_API_URL: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0";

fn main() {
    let args = Args::parse();
    println!("🔍 Scanning {} {}", args.package, args.version);

    let headers = HeaderMap::new(); // 空のヘッダーを用意
    let query = format!("{} {}", args.package, args.version);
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

    println!("Response: {:?}", response);
}
