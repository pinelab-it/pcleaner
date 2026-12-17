#!/usr/bin/env bash
# Point the Homebrew tap at a published release, through a pull request:
#
#   tools/update-tap.sh v0.1.0            # open a PR on pinelab-it/homebrew-tap
#   tools/update-tap.sh v0.1.0 --merge    # …and squash-merge it right away
#
# The tap's main branch only accepts pull requests. Needs the GitHub CLI (gh) signed in.
set -euo pipefail

usage() { echo "usage: tools/update-tap.sh vX.Y.Z [--merge] [--message TEXT]" >&2; exit 2; }
version=""
merge=false
message=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --merge) merge=true ;;
    --message) message="${2:?--message needs text}"; shift ;;
    v[0-9]*) version="$1" ;;
    *) usage ;;
  esac
  shift
done
[[ -n "$version" ]] || usage

repo="pinelab-it/pcleaner"
tap="pinelab-it/homebrew-tap"
here="$(cd "$(dirname "$0")/.." && pwd)"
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

  livecheck do
    url :stable
    strategy :github_latest
  end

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

cd "$work/tap"
# Commit with the same identity as this repository (e.g. a GitHub noreply address).
git config user.name "$(git -C "$here" config user.name)"
git config user.email "$(git -C "$here" config user.email)"
git add Formula/pcleaner.rb
if git diff --cached --quiet; then
  echo "Tap already points at ${version}: nothing to do."
  exit 0
fi

title="pcleaner ${version}${message:+: $message}"
branch="pcleaner-${version}"
if git ls-remote --exit-code --heads origin "$branch" >/dev/null 2>&1; then
  branch="${branch}-$(date +%Y%m%d%H%M%S)"
fi
git switch --quiet -c "$branch"
git commit --quiet -m "$title"
git push --quiet -u origin "$branch"

url="$(gh pr create --repo "$tap" --base main --head "$branch" --title "$title" --body "$(cat <<BODY
Points the \`pcleaner\` formula at [${version}](https://github.com/${repo}/releases/tag/${version}).

| Binary | sha256 |
|---|---|
| aarch64-apple-darwin | \`${arm}\` |
| x86_64-apple-darwin | \`${intel}\` |

Opened by \`tools/update-tap.sh\` in ${repo}.
BODY
)")"
echo "Pull request: $url"

if $merge; then
  gh pr merge "$url" --squash --delete-branch
  echo "Merged. Install with: brew install pinelab-it/tap/pcleaner"
else
  echo "Merge it to publish: gh pr merge $url --squash --delete-branch"
fi
