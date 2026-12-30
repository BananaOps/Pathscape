#!/bin/sh
# Scans each image of a snapshot with Trivy, one at a time: Trivy locks its
# cache. An image already scanned is skipped, so a stopped run can resume.
# Usage: scan.sh <snapshot directory>   (images are read from standard input)
set -u
dir=$1
mkdir -p "$dir/trivy"
touch "$dir/images.tsv"
: > "$dir/failed.txt"
while IFS= read -r image; do
  [ -n "$image" ] || continue
  file=$(printf %s "$image" | sha256sum | cut -c1-16).json
  if grep -q "	$file\$" "$dir/images.tsv"; then continue; fi
  if trivy image --quiet --scanners vuln --format json --disable-telemetry --timeout 15m \
      -o "$dir/trivy/$file" "$image" 2>>"$dir/trivy.log"; then
    printf '%s\t%s\n' "$image" "$file" >> "$dir/images.tsv"
    echo "scanned  $image"
  else
    rm -f "$dir/trivy/$file"
    echo "$image" >> "$dir/failed.txt"
    echo "FAILED   $image"
  fi
done
echo "$(wc -l < "$dir/images.tsv") images scanned, $(wc -l < "$dir/failed.txt") failed (see $dir/failed.txt and $dir/trivy.log)"
