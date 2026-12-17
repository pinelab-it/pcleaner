#!/usr/bin/env bash
# Point the Homebrew tap at a published release: ./tools/update-tap.sh v0.1.0
# Needs the GitHub CLI (gh) signed in, and push access to pinelab-it/homebrew-tap.
set -euo pipefail

version="${1:?usage: tools/update-tap.sh vX.Y.Z}"
repo="pinelab-it/pcleaner"
tap="pinelab-it/homebrew-tap"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

gh release download "$version" --repo "$repo" --pattern checksums.txt --dir "$work"
sum() { awk -v f="pcleaner-${version}-$1.tar.gz" '$2 == f { print $1 }' "$work/checksums.txt"; }
arm="$(sum aarch64-apple-darwin)"
intel="$(sum x86_64-apple-darwin)"
[[ -n "$arm" && -n "$intel" ]] || { echo "checksums missing in release $version" >&2; exit 1; }

git clone --quiet "git@github.com:${tap}.git" "$work/tap"
mkdir -p "$work/tap/Formula"
cat > "$work/tap/Formula/pcleaner.rb" <<EOF
class Pcleaner < Formula
  desc "See and clean what developer tools, AI models and apps leave on your Mac"
  homepage "https://github.com/${repo}"
  version "${version#v}"
  license "GPL-3.0-or-later"

  depends_on :macos

  if Hardware::CPU.arm?
    url "https://github.com/${repo}/releases/download/${version}/pcleaner-${version}-aarch64-apple-darwin.tar.gz"
    sha256 "${arm}"
  else
    url "https://github.com/${repo}/releases/download/${version}/pcleaner-${version}-x86_64-apple-darwin.tar.gz"
    sha256 "${intel}"
  end

  def install
    bin.install "pcleaner"
    pkgshare.install "skill"
  end

  def caveats
    <<~TEXT
      Run \`pcleaner\` for the interactive screen, or \`pcleaner --help\`.

      Claude Code skill (optional):
        mkdir -p ~/.claude/skills && ln -sfn #{opt_pkgshare}/skill/pcleaner ~/.claude/skills/pcleaner
    TEXT
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/pcleaner --version")
  end
end
EOF

# Commit with the same identity as this repository (e.g. a GitHub noreply address).
name="$(git -C "$(dirname "$0")/.." config user.name)"
email="$(git -C "$(dirname "$0")/.." config user.email)"
cd "$work/tap"
git config user.name "$name"
git config user.email "$email"
git add Formula/pcleaner.rb
if git diff --cached --quiet; then
  echo "Tap already points at ${version}."
  exit 0
fi
git commit --quiet -m "pcleaner ${version}${MESSAGE_SUFFIX:-}"
git push --quiet origin HEAD
echo "Tap updated: brew install pinelab-it/tap/pcleaner"
