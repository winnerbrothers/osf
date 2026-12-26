//! Used by interop/fuzz.py
use osf_core::*;
fn main() {
    let d: serde_json::Value = serde_json::from_slice(&std::fs::read(std::env::args().nth(1).unwrap()).unwrap()).unwrap();
    let k = Key::parse(d["key"].as_str().unwrap()).unwrap();
    let out: String = d["cases"].as_array().unwrap().iter().map(|c| {
        let s = c[1].as_str().unwrap();
        let ok = match c[0].as_str().unwrap() {
            "verify" => verify(&k, b"x", s, "data", None, now()),
            "decrypt" => decrypt(&k, s, "").is_ok(),
            "key" => Key::parse(s).is_ok(),
            _ => PlanetToken::parse(s).is_ok(),
        };
        if ok { '1' } else { '0' }
    }).collect();
    println!("{out}");
}
