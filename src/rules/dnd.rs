use super::*;

/// Replace the holder's last valid schedule only after validating the full
/// decrypted document. The caller keeps the previous value on decryption failure.
pub fn apply_dnd_update(
    current: &mut Option<DndSettings>,
    value: &Value,
) -> Result<(), DndSettingsRejection> {
    let next = parse_dnd_settings(value)?;
    *current = Some(next);
    Ok(())
}

pub fn parse_dnd_settings(value: &Value) -> Result<DndSettings, DndSettingsRejection> {
    let document: DndDocument =
        serde_json::from_value(value.clone()).map_err(|error| DndSettingsRejection {
            reason: error.to_string(),
        })?;
    Ok(CompiledDnd::new(document.dnd)?.settings)
}

pub(super) struct CompiledDnd {
    pub(super) settings: DndSettings,
    zone: arkret_canonical::timezone::IanaTimeZone,
    minutes: [u64; 23],
}

impl CompiledDnd {
    pub(super) fn new(settings: DndSettings) -> Result<Self, DndSettingsRejection> {
        let schedule = &settings.schedule;
        let valid_zone_shape = schedule.timezone.len() <= 64
            && schedule
                .timezone
                .split_once('/')
                .is_some_and(|(area, location)| {
                    [area, location].into_iter().all(|part| {
                        part.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
                            && part
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"._+/-".contains(&b))
                    })
                });
        let zone = valid_zone_shape
            .then(|| arkret_canonical::timezone::IanaTimeZone::parse(&schedule.timezone))
            .flatten()
            .ok_or_else(|| dnd_rejection("schedule.timezone must be a canonical IANA timezone"))?;
        if schedule.all_day && !schedule.periods.is_empty() {
            return Err(dnd_rejection(
                "schedule.periods must be empty when schedule.all_day is true",
            ));
        }
        if schedule.periods.len() > 32 {
            return Err(dnd_rejection("schedule.periods exceeds the v1 limit of 32"));
        }

        let mut minutes = [0u64; 23];
        let mut previous_start = None;
        let mut first_start = None;
        let mut previous_end = None;
        for period in &schedule.periods {
            let start = parse_hhmm(&period.start)
                .ok_or_else(|| dnd_rejection("period.start must be canonical HH:MM"))?;
            let end = parse_hhmm(&period.end)
                .ok_or_else(|| dnd_rejection("period.end must be canonical HH:MM"))?;
            if start == end {
                return Err(dnd_rejection(
                    "period start and end must differ; use schedule.all_day for all-day DND",
                ));
            }
            if previous_start.is_some_and(|previous| previous >= start) {
                return Err(dnd_rejection(
                    "schedule.periods must be sorted by strictly increasing start time",
                ));
            }
            if previous_end == Some(start) || first_start == Some(end) {
                return Err(dnd_rejection(
                    "adjacent schedule periods must be merged by the producer",
                ));
            }
            first_start.get_or_insert(start);
            previous_start = Some(start);
            previous_end = Some(end);

            for minute in period_minutes(start, end) {
                let word = &mut minutes[usize::from(minute / 64)];
                let bit = 1u64 << (minute % 64);
                if *word & bit != 0 {
                    return Err(dnd_rejection("schedule.periods must not overlap"));
                }
                *word |= bit;
            }
        }

        if settings.exceptions.len() > 64 {
            return Err(dnd_rejection("exceptions must contain at most 64 entries"));
        }
        let mut previous_exception: Option<&str> = None;
        for exception in &settings.exceptions {
            if exception.is_empty() || exception.chars().count() > 128 {
                return Err(dnd_rejection(
                    "exceptions entries must contain 1 to 128 characters",
                ));
            }
            if previous_exception.is_some_and(|previous| previous >= exception.as_str()) {
                return Err(dnd_rejection(
                    "exceptions must be sorted and contain no duplicates",
                ));
            }
            previous_exception = Some(exception);
        }
        Ok(Self {
            settings,
            zone,
            minutes,
        })
    }

    pub(super) fn minute_at(&self, instant: arkret_canonical::Timestamp) -> Option<u16> {
        let now = self.zone.local_datetime(instant)?;
        Some((now.hour() as u16) * 60 + now.minute() as u16)
    }

    pub(super) fn active(&self, minute: Option<u16>) -> bool {
        self.settings.schedule.all_day
            || minute.is_some_and(|m| {
                m < 1440 && self.minutes[usize::from(m / 64)] & (1u64 << (m % 64)) != 0
            })
    }
}

fn dnd_rejection(reason: impl Into<String>) -> DndSettingsRejection {
    DndSettingsRejection {
        reason: reason.into(),
    }
}

fn period_minutes(start: u16, end: u16) -> impl Iterator<Item = u16> {
    let end = if end < start { end + 1440 } else { end };
    (start..end).map(|m| m % 1440)
}

pub(super) fn apply_dnd(
    mut decision: NotificationDecision,
    dnd: &CompiledDnd,
    ctx: &NotificationEvalContext,
) -> NotificationDecision {
    if !dnd.settings.enabled
        || !dnd.active(dnd.minute_at(ctx.now.unwrap_or_else(arkret_canonical::Timestamp::now)))
        || decision
            .matched_rule_key
            .as_ref()
            .is_some_and(|key| dnd.settings.exceptions.binary_search(key).is_ok())
    {
        return decision;
    }
    decision.should_notify = false;
    decision.sound = NotificationSound::None;
    decision.highlight = false;
    decision.actions.clear();
    decision.actions.push(PushRuleAction::DontNotify);
    decision.dnd_suppressed = true;
    decision.reason = "suppressed by dnd schedule";
    decision
}

fn parse_hhmm(value: &str) -> Option<u16> {
    let bytes = value.as_bytes();
    if bytes.len() != 5
        || bytes[2] != b':'
        || !bytes[..2].iter().all(u8::is_ascii_digit)
        || !bytes[3..].iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    let (hour, minute) = value.split_once(':')?;
    let (hour, minute) = (hour.parse::<u16>().ok()?, minute.parse::<u16>().ok()?);
    (hour < 24 && minute < 60).then_some(hour * 60 + minute)
}
