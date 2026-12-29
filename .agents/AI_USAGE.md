# AI usage

AI tools are welcome in Klyvren work. The rules below keep the result trustworthy.

## For contributors

- **Disclose.** The pull request says which tool or model was used and for which part (code, tests, documents, review). One line is enough.
- **Understand it.** Read every changed line. The author must be able to explain it in review. Unread output is not submitted.
- **Verify it.** Run `scripts/check.sh`. A passing tool run is not a substitute for a test that fails without the change.
- **Own it.** The contributor, not the tool, is the author and answers for defects and licence problems.
- **Keep secrets out.** Never put real keys, passphrases, tokens, private files or personal data into a prompt, a test or a commit. Use fixed test values.
- **Check the claims.** AI tools invent function names, test results and facts. Confirm against the code and the documents.

## Extra care

Changes to `klyvren-format`, `klyvren-core`, `tools/`, the test vectors, the release workflow or the security documents need a second human reviewer. Output from an AI tool is a draft there, never a finished change.

## For reviewers

A reviewer may ask for the prompts or a plain explanation of any change, and may reject a change that the author cannot explain.

## For agents

The working rules are in [RULES.md](RULES.md).
