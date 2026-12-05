#!/bin/bash
# Owner-only publication of a new dedicated public tap. No main merges or CI workflows.
set -euo pipefail
root="${ITR_HOME:-$HOME/ITR}"
owner=Hritik-Vashishth
tap="$owner/homebrew-itr"
formula=b4c88dc82a02f277f3b447b227031eda4922b1ce
release=0527fbdd5b1b41b39fea7f73948bc17380e86bd4
test "$(gh api user --jq .login | tr '[:upper:]' '[:lower:]')" = "hritik-vashishth"
test "$(gh repo view "$owner/ITR" --json visibility --jq .visibility)" = PUBLIC
command -v brew >/dev/null
D="$(mktemp -d "${TMPDIR:-/tmp}/itr-tap.XXXXXX")"
echo "Tap staging: $D"
mkdir -p "$D/Formula"
git -C "$root" show "$formula:packaging/homebrew/Formula/itr.rb" > "$D/Formula/itr.rb"
git -C "$root" show "$release:docs/release-v0.3.0-rc1.md" > "$D/release-notes.md"
ruby -c "$D/Formula/itr.rb"
printf '%s\n' '# ITR Homebrew tap' '' 'Install: `brew install hritik-vashishth/itr/itr`' '' 'Source and scope: https://github.com/Hritik-Vashishth/ITR/tree/itr-v0.3-independence' > "$D/README.md"
git -C "$D" init -b main
git -C "$D" add Formula/itr.rb README.md
git -C "$D" commit -m "Add ITR 0.3.0 RC1 formula"
# Existing repo or failed creation stops rather than overwrites.
gh repo create "$tap" --public --description "Homebrew distribution of Inspectable Text Relay"
gh api --method PUT "repos/$tap/actions/permissions" -F enabled=false
test "$(gh api "repos/$tap/actions/permissions" --jq .enabled)" = false
git -C "$D" -c credential.helper= -c 'credential.helper=!gh auth git-credential' push "https://github.com/$tap.git" HEAD:refs/heads/main
brew install hritik-vashishth/itr/itr
brew test hritik-vashishth/itr/itr
# Explicit prerelease only after package smoke test; immutable tested code plus release docs.
gh release create v0.3.0-rc1 --repo "$owner/ITR" --target "$release" --prerelease --title "ITR v0.3.0 RC1 — Universal Relay" --notes-file "$D/release-notes.md"
gh release view v0.3.0-rc1 --repo "$owner/ITR" --json url,tagName,isPrerelease
echo "ITR Homebrew publication and smoke test complete."
