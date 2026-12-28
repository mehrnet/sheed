use super::*;

fn nightly() -> Quota {
    Quota {
        gb: 100,
        schedule: Some(Schedule {
            tz_offset_15m: 14,
            days: 0x7f,
            start_slot: 8,
            end_slot: 28,
        }),
        duration_h: 720,
        priority: 1,
        burnable: false,
    }
}

#[test]
fn nightly_golden_encoding() {
    let enc = nightly().encode().unwrap();
    assert_eq!(
        enc,
        [
            0x02, 0x0e, 0x7f, 0x08, 0x1c, 0x00, 0x02, 0xd0, 0x00, 0x00, 0x00, 0x64, 0x01, 0x00,
            0x00, 0x00
        ]
    );
    assert_eq!(Quota::decode(1, &enc).unwrap(), nightly());
}

#[test]
fn all_day_golden_encoding() {
    let p = Quota {
        gb: 100,
        schedule: None,
        duration_h: 720,
        priority: 2,
        burnable: false,
    };
    let enc = p.encode().unwrap();
    assert_eq!(
        enc,
        [
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xd0, 0x00, 0x00, 0x00, 0x64, 0x02, 0x00,
            0x00, 0x00
        ]
    );
    assert_eq!(Quota::decode(1, &enc).unwrap(), p);
}

#[test]
fn rejects_roaming_tokens() {
    // The old roaming golden vector: kind bit 1 with a 500 centi/GiB rate.
    let enc = [
        0x07, 0x0e, 0x18, 0x00, 0x60, 0x02, 0x02, 0xd0, 0x00, 0x00, 0x01, 0xf4, 0xc8, 0x00, 0x00,
        0x00,
    ];
    assert_eq!(
        Quota::decode(1, &enc),
        Err(BillingError::InvalidOrderOpts(
            "roaming vouchers are no longer supported"
        ))
    );
}

#[test]
fn rejects_reserved_bits_and_bytes() {
    let mut enc = nightly().encode().unwrap();
    enc[0] |= 0x08;
    assert!(Quota::decode(1, &enc).is_err());
    let mut enc = nightly().encode().unwrap();
    enc[15] = 1;
    assert!(Quota::decode(1, &enc).is_err());
}

#[test]
fn rejects_non_canonical_schedule_bytes() {
    let mut enc = Quota {
        gb: 1,
        schedule: None,
        duration_h: 1,
        priority: 0,
        burnable: false,
    }
    .encode()
    .unwrap();
    enc[2] = 1;
    assert!(Quota::decode(1, &enc).is_err());
}

#[test]
fn rejects_invalid_ranges() {
    let mut p = nightly();
    p.duration_h = 0;
    assert!(p.validate().is_err());
    p.duration_h = 8761;
    assert!(p.validate().is_err());
    p.duration_h = 720;
    p.gb = 0;
    assert!(p.validate().is_err());
    p.gb = 1;
    p.schedule.as_mut().unwrap().start_slot = 96;
    assert!(p.validate().is_err());
    p.schedule.as_mut().unwrap().start_slot = 5;
    p.schedule.as_mut().unwrap().end_slot = 5;
    assert!(p.validate().is_err());
}

#[test]
fn rejects_other_contract_versions() {
    let enc = nightly().encode().unwrap();
    assert_eq!(
        Quota::decode(2, &enc),
        Err(BillingError::UnsupportedContract(2))
    );
}

#[test]
fn rejects_out_of_range_days_and_offsets() {
    let mut p = nightly();
    p.schedule.as_mut().unwrap().days = 0x80;
    assert!(p.validate().is_err());
    p.schedule.as_mut().unwrap().days = 0;
    assert!(p.validate().is_err());

    let mut p = nightly();
    p.schedule.as_mut().unwrap().tz_offset_15m = 57;
    assert!(p.validate().is_err());
    p.schedule.as_mut().unwrap().tz_offset_15m = -49;
    assert!(p.validate().is_err());
    p.schedule.as_mut().unwrap().tz_offset_15m = 56;
    assert!(p.validate().is_ok());
    p.schedule.as_mut().unwrap().tz_offset_15m = -48;
    assert!(p.validate().is_ok());
}

#[test]
fn legacy_reserved_byte_is_ignored_but_reencoded_as_zero() {
    let mut enc = nightly().encode().unwrap();
    enc[5] = 7;
    assert_eq!(Quota::decode(1, &enc).unwrap(), nightly());
    assert_eq!(Quota::decode(1, &enc).unwrap().encode().unwrap()[5], 0);
}
