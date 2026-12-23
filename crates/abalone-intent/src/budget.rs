use std::cell::Cell;

/// Aggregate synthesis budget shared by curl expansion, joined-path
/// accounting, and trap prefix evidence expansion across one lowered program.
const PROGRAM_SYNTHESIS_BUDGET_BYTES: usize = 8 * 1024 * 1024;

thread_local! {
    /// `None` means no active program guard: standalone helper calls keep
    /// their existing per-command budgets.
    static SYNTHESIS_BUDGET: Cell<Option<usize>> = const { Cell::new(None) };
}

pub(crate) struct SynthesisBudgetGuard {
    previous: Option<usize>,
}

impl Drop for SynthesisBudgetGuard {
    fn drop(&mut self) {
        SYNTHESIS_BUDGET.with(|budget| budget.set(self.previous));
    }
}

/// Reset the aggregate synthesis budget for one lowered program. Nested
/// guards restore the enclosing budget when dropped.
pub(crate) fn synthesis_budget_guard() -> SynthesisBudgetGuard {
    let previous =
        SYNTHESIS_BUDGET.with(|budget| budget.replace(Some(PROGRAM_SYNTHESIS_BUDGET_BYTES)));
    SynthesisBudgetGuard { previous }
}

/// Consume bytes from the active program synthesis budget. Returns `false`
/// once the budget is exhausted; callers fail closed with conservative
/// unresolved evidence while retaining any already-recorded structured effects.
pub(crate) fn consume_synthesis_budget(bytes: usize) -> bool {
    if bytes == 0 {
        return true;
    }
    SYNTHESIS_BUDGET.with(|budget| match budget.get() {
        None => true,
        Some(remaining) if bytes <= remaining => {
            budget.set(Some(remaining - bytes));
            true
        }
        Some(_) => {
            budget.set(Some(0));
            false
        }
    })
}

/// Consume bytes only when the whole request fits, leaving the remaining
/// budget untouched on failure. Evidence collectors use this so one oversized
/// entry cannot starve later bounded or effectful evidence.
pub(crate) fn try_consume_synthesis_budget(bytes: usize) -> bool {
    if bytes == 0 {
        return true;
    }
    SYNTHESIS_BUDGET.with(|budget| match budget.get() {
        None => true,
        Some(remaining) if bytes <= remaining => {
            budget.set(Some(remaining - bytes));
            true
        }
        Some(_) => false,
    })
}
