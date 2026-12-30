/// Independent dimension of a deterministic risk assessment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RiskAxis {
    Damage,
    Disclosure,
    Uncertainty,
    TargetSensitivity,
    DangerousComposition,
}

impl RiskAxis {
    /// All axes in the stable public iteration order.
    pub const ALL: [Self; 5] = [
        Self::Damage,
        Self::Disclosure,
        Self::Uncertainty,
        Self::TargetSensitivity,
        Self::DangerousComposition,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Damage => "damage",
            Self::Disclosure => "disclosure",
            Self::Uncertainty => "uncertainty",
            Self::TargetSensitivity => "target_sensitivity",
            Self::DangerousComposition => "dangerous_composition",
        }
    }

    pub(crate) const fn index(self) -> usize {
        self as usize
    }
}

/// Five independently capped scores, in [`RiskAxis::ALL`] order.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RiskAxes {
    values: [u8; 5],
}

impl RiskAxes {
    /// Construct scores, clamping each supplied value to 99.
    #[must_use]
    pub fn new(values: [u8; 5]) -> Self {
        Self {
            values: values.map(|value| value.min(99)),
        }
    }

    #[must_use]
    pub fn get(&self, axis: RiskAxis) -> u8 {
        self.values[axis.index()]
    }

    /// Iterate through every axis in [`RiskAxis::ALL`] order.
    pub fn iter(&self) -> impl Iterator<Item = (RiskAxis, u8)> + '_ {
        RiskAxis::ALL
            .into_iter()
            .map(move |axis| (axis, self.get(axis)))
    }

    /// Upward-rounded saturating union; a heuristic, not a probability.
    ///
    /// The largest residual product is 99^5 = 9,509,900,499, which fits in
    /// `u64`. Only the final division rounds, so no intermediate precision is lost.
    #[must_use]
    pub fn overall_score(&self) -> u8 {
        const SCALE: u64 = 99 * 99 * 99 * 99;
        let residual = self
            .values
            .iter()
            .fold(1u64, |product, &value| product * u64::from(99 - value));
        (99 - residual / SCALE) as u8
    }
}
