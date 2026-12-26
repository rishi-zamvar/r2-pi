These rules are followed by Claude but NOT enforced by code. Rules the guard enforces live in trading.toml.

# Trading rules (owner, plain words)

Write strategy rules here that can't be a key in trading.toml. They are added to the system prompt for strategy runs.

Note on the guard: one review can back several identical orders placed within 5 minutes of it. Each one still counts toward the limits.
