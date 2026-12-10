use serde_json::json;

use super::NumericDate;

use super::NumericDateErrors;

use super::constants::MAX_NUMERIC_DATE;

/// Parsed the way the claims set will be, so the number keeps the form it was written in.
fn read(text: &str) -> Result<NumericDate, NumericDateErrors> {
    NumericDate::read(serde_json::from_str(text).unwrap())
}

#[test]
fn the_epoch_and_the_end_of_9999_are_the_bounds() {
    assert_eq!(read("0").map(NumericDate::as_secs), Ok(0));

    assert_eq!(
        read("253402300799").map(NumericDate::as_secs),
        Ok(MAX_NUMERIC_DATE)
    );

    assert_eq!(read("253402300800"), Err(NumericDateErrors::OutOfRange));
}

#[test]
fn a_fraction_or_an_exponent_is_not_an_integer() {
    for text in ["1700000000.5", "1700000000.0", "1.7e9"] {
        assert_eq!(read(text), Err(NumericDateErrors::NotAnInteger), "{text}");
    }
}

#[test]
fn a_date_before_the_epoch_is_refused() {
    assert_eq!(read("-1"), Err(NumericDateErrors::Negative));
}

#[test]
fn a_number_too_big_for_a_u64_is_out_of_range() {
    assert_eq!(
        read("18446744073709551616"),
        Err(NumericDateErrors::OutOfRange)
    );
}

#[test]
fn a_number_written_as_a_string_is_not_a_date() {
    assert_eq!(
        NumericDate::read(json!("1700000000")),
        Err(NumericDateErrors::WrongType)
    );
}
