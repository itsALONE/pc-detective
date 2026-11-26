use pcdx_optimizer::{
    cards,
    catalog::{catalog, VERSION},
    detective::investigate,
    hardware::detect,
    preview,
    scan::{inspect, Observation, Scan, Status},
    Filter, Selection,
};
use std::collections::BTreeMap;
fn run() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let cmd = args.next().unwrap_or_else(|| "help".into());
    if cmd == "help" {
        println!("catalog [QUERY] | scan [QUERY] | summary | hardware | detective | baseline RC3_REPORT.json | preview ID=on ID=off\nفهرس الخيارات، فحص للقراءة فقط، ملخص الجهاز، كشف العتاد، محقق التعديلات، أو معاينة الاختيارات.");
        return Ok(());
    }
    if cmd == "baseline" {
        let path = args.next().ok_or("expected a diagnostic report path")?;
        if args.next().is_some() {
            return Err("expected one report".into());
        }
        let report = pcdx_optimizer::diagnostics::baseline(
            std::fs::File::open(path).map_err(|e| e.to_string())?,
        )?;
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    let c = catalog()?;
    if !matches!(
        cmd.as_str(),
        "catalog" | "summary" | "scan" | "hardware" | "detective" | "preview"
    ) {
        return Err("unknown command".into());
    }
    let mut selected = Selection::new();
    let query = if cmd == "preview" {
        for arg in args {
            let (id, value) = arg.split_once('=').ok_or("expected ID=on or ID=off")?;
            let on = match value {
                "on" => true,
                "off" => false,
                _ => return Err("expected on or off".into()),
            };
            if selected.insert(id.to_string(), on).is_some() {
                return Err("duplicate selection".into());
            }
        }
        if selected.is_empty() {
            return Err("choose at least one catalog item".into());
        }
        String::new()
    } else {
        args.collect::<Vec<_>>().join(" ")
    };
    let s = if cmd == "catalog" {
        Scan::new()
    } else {
        inspect()?
    };
    let result=match cmd.as_str(){
        "preview"=>serde_json::to_value(preview(&c,&s,&selected)),
        "hardware"=>serde_json::to_value(detect(&s)),
        "detective"=>serde_json::to_value(investigate(&c,&s)),
        "summary"=>{
            let mut classes=BTreeMap::new();let mut states=BTreeMap::new();
            for row in cards(&c,&s,&selected,&Filter::default()){*classes.entry(format!("{:?}",row.definition.class)).or_insert(0)+=1;*states.entry(format!("{:?}",row.observed.status)).or_insert(0)+=1;}
            let probes:BTreeMap<_,_>=s.iter().map(|(k,v)|(k,(&v.status,v.rows.len()))).collect();
            let hardware:BTreeMap<_,_>=["os","cpu","gpu","ram","chassis","battery","storage","gaming","power"].into_iter().map(|k|(k,s.get(k).cloned().unwrap_or_else(||Observation::empty(Status::Unknown)))).collect();
            let hardware_profile = detect(&s);
            Ok(serde_json::json!({"version":VERSION,"definitions":c.len(),"classes":classes,"states":states,"probes":probes,"hardware":hardware,"hardware_profile":hardware_profile}))
        }
        _=>serde_json::to_value(cards(&c,&s,&selected,&Filter{query:&query,..Default::default()}))
    }.map_err(|e|e.to_string())?;
    println!(
        "{}",
        serde_json::to_string_pretty(&result).map_err(|e| e.to_string())?
    );
    Ok(())
}
fn main() -> std::process::ExitCode {
    if let Err(e) = run() {
        eprintln!("{e}");
        std::process::ExitCode::FAILURE
    } else {
        std::process::ExitCode::SUCCESS
    }
}
