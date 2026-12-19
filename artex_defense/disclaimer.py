"""The one disclaimer used in the README files and the UI footer.

What this code does: one small defensive example per book chapter --
detection, mitigation or verification -- that a reader can run and
test locally.  What it does not do: it is not a complete security
product, it makes no network calls, and its limits are stated in each
module docstring and chapter README.
"""

DISCLAIMER = (
    "Teaching examples for defensive work on systems you own or are "
    "authorised in writing to protect or test. Each example shows one "
    "defensive idea with its limits stated; it is not a complete "
    "security product and carries no warranty. Review, adapt and test "
    "any code in your own environment before relying on it."
)

DISCLAIMER_MD = (
    "> **Disclaimer.** " + DISCLAIMER
)
