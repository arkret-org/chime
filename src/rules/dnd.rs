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
    validate_dnd_settings(&document.dnd)?;
    Ok(document.dnd)
}

fn validate_dnd_settings(settings: &DndSettings) -> Result<(), DndSettingsRejection> {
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
    if !valid_zone_shape
        || arkret_canonical::timezone::IanaTimeZone::parse(&schedule.timezone).is_none()
    {
        return Err(dnd_rejection(
            "schedule.timezone must be a canonical IANA timezone",
        ));
    }
    if schedule.tzdb_version != DND_TZDB_VERSION {
        return Err(dnd_rejection(format!(
            "schedule.tzdb_version must be {DND_TZDB_VERSION}"
        )));
    }
    if schedule.all_day && !schedule.periods.is_empty() {
        return Err(dnd_rejection(
            "schedule.periods must be empty when schedule.all_day is true",
        ));
    }
    if schedule.periods.len() > 32 {
        return Err(dnd_rejection("schedule.periods exceeds the v1 limit of 32"));
    }

    let mut occupied = [false; 24 * 60];
    let mut previous_start = None;
    let mut parsed_periods = Vec::with_capacity(schedule.periods.len());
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
        previous_start = Some(start);

        for minute in period_minutes(start, end) {
            if occupied[minute as usize] {
                return Err(dnd_rejection("schedule.periods must not overlap"));
            }
            occupied[minute as usize] = true;
        }
        parsed_periods.push((start, end));
    }

    for (index, (start, end)) in parsed_periods.iter().enumerate() {
        if parsed_periods
            .iter()
            .enumerate()
            .any(|(other_index, (other_start, other_end))| {
                index != other_index && (end == other_start || start == other_end)
            })
        {
            return Err(dnd_rejection(
                "adjacent schedule periods must be merged by the producer",
            ));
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
    Ok(())
}

fn dnd_rejection(reason: impl Into<String>) -> DndSettingsRejection {
    DndSettingsRejection {
        reason: reason.into(),
    }
}

fn period_minutes(start: u16, end: u16) -> impl Iterator<Item = u16> {
    (0..24 * 60).filter(move |minute| {
        if start < end {
            (start..end).contains(minute)
        } else {
            *minute >= start || *minute < end
        }
    })
}

pub(super) fn apply_dnd(
    mut decision: NotificationDecision,
    dnd: Option<&DndSettings>,
    ctx: &NotificationEvalContext,
) -> NotificationDecision {
    if !decision.should_notify {
        return decision;
    }
    let Some(dnd) = dnd else {
        return decision;
    };
    if !dnd.enabled
        || !dnd_active(
            dnd,
            schedule_minute_at(
                &dnd.schedule.timezone,
                ctx.now.unwrap_or_else(arkret_canonical::Timestamp::now),
            ),
        )
    {
        return decision;
    }
    if decision
        .matched_rule_id
        .as_ref()
        .is_some_and(|rule_id| dnd.exceptions.iter().any(|exception| exception == rule_id))
    {
        return decision;
    }
    decision.should_notify = false;
    decision.sound = NotificationSound::None;
    decision.highlight = false;
    decision.actions = vec![PushRuleAction::DontNotify.as_str().to_owned()];
    decision.dnd_suppressed = true;
    decision.reason = "suppressed by dnd schedule".to_owned();
    decision
}

pub(super) fn dnd_active(dnd: &DndSettings, local_minute: Option<u16>) -> bool {
    if dnd.schedule.all_day {
        return true;
    }
    let Some(minute) = local_minute else {
        return false;
    };
    dnd.schedule.periods.iter().any(|period| {
        let (Some(start), Some(end)) = (parse_hhmm(&period.start), parse_hhmm(&period.end)) else {
            return false;
        };
        start != end
            && if start < end {
                (start..end).contains(&minute)
            } else {
                minute >= start || minute < end
            }
    })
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

pub(super) fn schedule_minute_at(
    timezone: &str,
    instant: arkret_canonical::Timestamp,
) -> Option<u16> {
    let timezone = arkret_canonical::timezone::IanaTimeZone::parse(timezone)?;
    let now = timezone.local_datetime(instant)?;
    Some((now.hour() as u16) * 60 + now.minute() as u16)
}
