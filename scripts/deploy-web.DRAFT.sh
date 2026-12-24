#!/bin/sh
# =====================================================================
# DRAFT, NOT RUN
# Singulant Proof web deploy script, DRAFT for review only.
# This draft has not been run.  It changes nothing on any server.
# It must not be run without the owner's explicit approval of a specific
# deploy, recorded in a filled DEPLOY-RECORD-TEMPLATE.
# Publisher: The Singulant
# =====================================================================
#
# Purpose: put the tracked web files, including web/config.js, on the
# public Proof page from a recorded commit, and write a deploy record.
#
# Secrets: none.  A secret scan of the deployed config.js and of the local
# copy found one setting only:
#     SINGULANT_PROOF_API_BASE = "https://proof.thesingulant.ai"
# which is a public API base URL, not a secret.  No key, token, password,
# private address or private repo link is present, so no placeholder was
# needed.  If a future setting is a secret, replace its value with a named
# placeholder such as <SINGULANT_PROOF_API_KEY_PLACEHOLDER>, keep the real
# value out of the repo, and list the placeholder here:
#     (none today)
# This script never stores, prints or reads credentials.  Any upload
# credential stays in the operator's own environment and is never written
# to the repo or the deploy record.
#
# Usage (when approved, and only then):
#     sh deploy-web.DRAFT.sh <full-40-hex-commit> <local-staging-dir>
#
# Planned steps:
#   1. Refuse to continue unless DRAFT mode is explicitly lifted by the
#      owner.  As drafted, the script exits here.
#   2. Check the commit argument is exactly 40 lowercase hex characters.
#   3. Check out that commit into a clean local export directory.
#   4. Run the secret scan over web/config.js and stop on any hit.
#   5. Record sha256 of each web file before upload.
#   6. Ask the operator to confirm the backup of the current live files
#      exists (rollback source).
#   7. Upload web/index.html, web/app.js, web/styles.css, web/config.js
#      and web/.htaccess to the Proof web directory.  (Upload method is
#      chosen by the owner at approval time; none is wired here.)
#   8. Verify by public HTTP GET that
#      https://www.thesingulant.ai/proof/config.js sha256 equals the
#      recorded web/config.js sha256.
#   9. Fill the deploy record from DEPLOY-RECORD-TEMPLATE.

set -eu

echo "DRAFT, NOT RUN: this deploy script is a draft and exits without doing anything." >&2
exit 1

# ---- Everything below is draft reference only and is unreachable. ----

COMMIT="${1:-}"
STAGING="${2:-}"

case "$COMMIT" in
  *[!0-9a-f]* | "") echo "commit must be full 40-hex" >&2; exit 2 ;;
esac
[ "${#COMMIT}" -eq 40 ] || { echo "commit must be full 40-hex" >&2; exit 2; }

FILES="index.html app.js styles.css config.js .htaccess"
for f in $FILES; do
  sha256sum "$STAGING/web/$f"
done

# Secret scan of config.js: fail on common secret markers.
if grep -n -E -i '(api[_-]?key|secret|token|password|passwd|BEGIN [A-Z ]*PRIVATE KEY|ghp_|github_pat_)' "$STAGING/web/config.js"; then
  echo "secret scan hit in web/config.js; stop" >&2
  exit 3
fi

# Upload step intentionally not written: the owner chooses the method at approval time.
