//! Simulate changes to the Enabled property of 6 safe Group F scheduled-task candidates
//! (Feedback Siuf, Maps notifications/updates, Offline Files sync). Build-specific dependency safety is unverified.
use crate::{
    catalog::Catalog,
    scan::{gaming_clear, supported, Scan, Status},
    Selection,
};
use pcdx_recovery::ResourceId;

pub fn is_candidate(id: &str) -> bool {
    matches!(
        id,
        "task.dmclient"
            | "task.dmclientonscenariodownload"
            | "task.mapstoasttask"
            | "task.mapsupdatetask"
            | "task.background-synchronization"
            | "task.logon-synchronization"
    )
}
pub fn only_feedback_tasks(selected: &Selection) -> bool {
    !selected.is_empty() && selected.keys().all(|id| is_candidate(id))
}

pub struct TaskToggle {
    pub id: ResourceId,
    pub observed: bool,
    pub desired: bool,
}

pub fn rehearsal(
    cat: &Catalog,
    scan: &Scan,
    selected: &Selection,
) -> Result<Vec<TaskToggle>, String> {
    if !only_feedback_tasks(selected) || !gaming_clear(scan) {
        return Err("Choose only feedback tasks with a clear gaming scan / تتطلب المحاكاة اختيار مهام الملاحظات وحدها واجتياز فحص الألعاب".into());
    }
    let mut toggles = Vec::new();
    for (id, desired) in selected {
        let def = cat
            .get(id)
            .filter(|def| supported(def, scan))
            .ok_or("Unsupported Windows client / إصدار ويندوز غير مدعوم")?;
        let rows = &scan
            .get(id)
            .filter(|o| o.status == Status::Known)
            .ok_or_else(|| format!("{id}: registration unavailable / تعذّر التحقق من تسجيل المهمة"))?
            .rows;
        let [row] = rows.as_slice() else {
            return Err(format!(
                "{id}: missing or ambiguous task / المهمة مفقودة أو غير محددة"
            ));
        };
        if !row.key.eq_ignore_ascii_case(&def.target) {
            return Err(format!("{id}: task path mismatch / مسار المهمة غير مطابق"));
        }
        let observed = match (row.enabled, row.detail.as_str()) {
            (Some(true), "TaskState=3") => true,
            (Some(false), "TaskState=1") => false,
            _ => {
                return Err(format!(
                    "{id}: busy or unverified task state / المهمة مشغولة أو حالتها غير مؤكدة"
                ))
            }
        };
        toggles.push(TaskToggle {
            id: ResourceId::new(id).map_err(|e| e.to_string())?,
            observed,
            desired: *desired,
        });
    }
    Ok(toggles)
}
