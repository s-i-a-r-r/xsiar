#!/usr/bin/env bash
# Build the pinned command-line verifier outside the source tree.
set -euo pipefail
cd "$(dirname "$0")/.."
python3 -m unittest formal.test_checks
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
(
  cd "$work"
  curl --proto '=https' --proto-redir '=https' --fail --silent --show-error --location --retry 3 \
    https://bblanche.gitlabpages.inria.fr/proverif/proverif2.05.tar.gz -o source.tgz
  echo '4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4  source.tgz' | sha256sum --check -
  tar xzf source.tgz
  cd proverif2.05
  ./build -nointeract
  test -x proverif
)
PATH="$work/proverif2.05:$PATH" python3 formal/check.py "$@"
