"""Strip build time and host attributes before APK alignment and signing."""
import sys
from zipfile import ZIP_DEFLATED, ZIP_STORED, ZipFile, ZipInfo


def normalize(source, dest):
    with ZipFile(source) as raw, ZipFile(dest, "x") as out:
        names = raw.namelist()
        if len(set(names)) != len(names):
            raise ValueError("Duplicate APK entry")
        for name in sorted(names):
            if name.startswith(("/", "META-INF/")) or ".." in name.split("/"):
                raise ValueError("Expected an unsigned APK")
            entry = ZipInfo(name, date_time=(2000, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            method = ZIP_STORED if name == "resources.arsc" else ZIP_DEFLATED
            out.writestr(entry, raw.read(name), compress_type=method)
    with ZipFile(source) as raw, ZipFile(dest) as after:
        if sorted(raw.namelist()) != after.namelist() or any(
            raw.read(n) != after.read(n) for n in raw.namelist()
        ):
            raise ValueError("APK contents changed")


if __name__ == "__main__":
    normalize(*sys.argv[1:])
