#!/usr/bin/env bash
# Rebuilds the bundled CycloneDX threat model schema from the pinned commit
# of the CycloneDX specification's 2.0-dev branch, using CycloneDX's own
# schema bundler. CycloneDX 2.0 is not released yet; re-pin on purpose.
#
# The external SPDX, behaviour taxonomy and cryptography definition schemas
# are bundled too, so the output is fully self-contained.
#
# Usage: cyclonedx/build-schema.sh
# Requires: git, node (22+), npm
set -euo pipefail

SPEC_REPO="https://github.com/CycloneDX/specification.git"
SPEC_BRANCH="2.0-dev"
SPEC_COMMIT="af522c00512170a677885525b3c2796ce183ed0b"

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

git clone --quiet --branch "$SPEC_BRANCH" "$SPEC_REPO" "$work/spec"
git -C "$work/spec" checkout --quiet "$SPEC_COMMIT"

# Mirror the specification's layout so the modules' relative $refs resolve:
# lib/2.0/modules/*.schema.json, with the external schemas in lib/. The
# bundler embeds every schema under lib/, so nothing is left external.
lib="$work/build/lib"
mkdir -p "$lib/2.0/modules"
cp "$work/spec/schema/2.0/modules/"*.schema.json "$lib/2.0/modules/"
for external in spdx behavior-taxonomy cryptography-defs; do
    cp "$work/spec/schema/$external.schema.json" "$lib/"
done
cp "$here/cyclonedx-threat-model-2.0.schema.json" "$lib/2.0/"

# CycloneDX's bundler targets Node.js 24.2+. It is called through its exported
# main() with a RegExp.escape polyfill, so Node.js 22 works too.
bundler="$work/spec/tools/src/main/js/bundler"
(cd "$bundler" && npm ci --silent)
node --input-type=module -e '
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
RegExp.escape ??= (s) => String(s).replace(/[\\^$.*+?()[\]{}|\/-]/g, "\\$&");
const { default: main } = await import(pathToFileURL(resolve(process.argv[1], "cli.js")).href);
const res = await main(resolve(process.argv[3]), resolve(process.argv[2]));
if (res.bundled.external.length || res.validationWarnings.length) {
    console.error("external refs or warnings:", res.bundled.external, res.validationWarnings);
    process.exit(1);
}
' "$bundler" "$lib" "$lib/2.0/cyclonedx-threat-model-2.0.schema.json"

cp "$lib/2.0/cyclonedx-threat-model-2.0-bundled.schema.json" "$here/"
echo "Bundled schema written to $here (CycloneDX 2.0-dev commit ${SPEC_COMMIT:0:7})"
