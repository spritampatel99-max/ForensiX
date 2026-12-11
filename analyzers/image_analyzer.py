"""Image metadata extraction (Pillow primary, ExifRead optional)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from analyzers.base import AnalysisOutput

try:
    from PIL import ExifTags, Image
    PIL_AVAILABLE = True
except ImportError:  # pragma: no cover - dependency missing is surfaced to the analyst
    PIL_AVAILABLE = False

try:
    import exifread
    EXIFREAD_AVAILABLE = True
except ImportError:  # pragma: no cover
    EXIFREAD_AVAILABLE = False


def _rational(value: Any) -> float | None:
    try:
        if isinstance(value, tuple) and len(value) == 2:
            denominator = value[1]
            return round(value[0] / denominator, 6) if denominator else None
        return float(value)
    except (TypeError, ValueError, ZeroDivisionError):
        return None


def _to_degrees(values: Any, ref: Any) -> float | None:
    try:
        degrees = _rational(values[0])
        minutes = _rational(values[1])
        seconds = _rational(values[2])
        if degrees is None or minutes is None or seconds is None:
            return None
        result = degrees + minutes / 60 + seconds / 3600
        if str(ref).upper() in {"S", "W"}:
            result = -result
        return round(result, 6)
    except (TypeError, ValueError, IndexError):
        return None


def _format_exif_value(value: Any) -> str:
    if isinstance(value, bytes):
        for encoding in ("utf-8", "utf-16", "latin-1"):
            try:
                return value.decode(encoding).strip("\x00 ")
            except UnicodeDecodeError:
                continue
        return f"<{len(value)} bytes>"
    if isinstance(value, tuple):
        return ", ".join(str(item) for item in value)
    return str(value)


def analyze_image(path: str | Path, *, display_name: str = "") -> AnalysisOutput:
    output = AnalysisOutput(analyzer="image_analyzer", category="image")
    file_path = Path(path)
    if not PIL_AVAILABLE:
        output.fail("Pillow is not installed; image metadata cannot be extracted.")
        return output

    try:
        # Opening does not decode the full image until needed and never writes.
        with Image.open(file_path) as image:
            image.verify()
    except Exception as exc:
        output.fail(f"Image could not be validated (corrupt or unsupported): {exc}")
        return output

    try:
        with Image.open(file_path) as image:
            output.add("Format", image.format, source="Pillow", note="Container format reported by the decoder.")
            output.add("Width", image.width, source="Pillow")
            output.add("Height", image.height, source="Pillow")
            output.add("Mode", image.mode, source="Pillow")
            output.add("Frames", getattr(image, "n_frames", 1), source="Pillow")
            output.add("Animation", "yes" if getattr(image, "is_animated", False) else "no", source="Pillow")

            exif: dict[int, Any] = {}
            try:
                raw_exif = image.getexif()
                exif = dict(raw_exif) if raw_exif else {}
            except Exception as exc:
                output.warn(f"EXIF block could not be parsed: {exc}")

            if not exif:
                output.notes.append("No EXIF metadata was found in this image.")
            else:
                tag_names = {int(key): str(value) for key, value in ExifTags.TAGS.items()}
                output.add("EXIF entries", len(exif), source="Pillow EXIF", value_type="integer")
                for tag_id, value in exif.items():
                    name = tag_names.get(tag_id, f"Tag {tag_id}")
                    if name in {"MakerNote", "UserComment", "ImageDescription"} and isinstance(value, bytes):
                        output.add(name, f"<{len(value)} bytes, not displayed>", source="Pillow EXIF")
                    elif name == "GPSInfo":
                        continue
                    else:
                        output.add(name, _format_exif_value(value), source="Pillow EXIF")

                gps_info: dict[int, Any] = {}
                try:
                    gps_ifd = image.getexif().get_ifd(ExifTags.IFD.GPSInfo)
                    gps_info = dict(gps_ifd) if gps_ifd else {}
                except Exception:
                    gps_info = {}

                if gps_info:
                    gps_tags = {int(key): str(value) for key, value in ExifTags.GPSTAGS.items()}
                    latitude = _to_degrees(
                        gps_info.get(2), gps_info.get(1)
                    )
                    longitude = _to_degrees(
                        gps_info.get(4), gps_info.get(3)
                    )
                    altitude = _rational(gps_info.get(6))
                    if latitude is not None:
                        output.add("GPS latitude", latitude, source="Pillow EXIF GPS", value_type="decimal")
                    if longitude is not None:
                        output.add("GPS longitude", longitude, source="Pillow EXIF GPS", value_type="decimal")
                    if altitude is not None:
                        output.add("GPS altitude (m)", altitude, source="Pillow EXIF GPS")
                    if latitude is not None or longitude is not None:
                        output.warn(
                            "GPS metadata can reveal a sensitive location. Consider whether it belongs "
                            "in an exported report."
                        )
                    for tag_id, value in gps_info.items():
                        name = gps_tags.get(tag_id, f"GPS tag {tag_id}")
                        if name not in {"GPSLatitude", "GPSLongitude", "GPSLatitudeRef", "GPSLongitudeRef", "GPSAltitude"}:
                            output.add(f"GPS {name}", _format_exif_value(value), source="Pillow EXIF GPS")

                # Camera and capture fields commonly used in investigations.
                def exif_value(tag_name: str):
                    for tag_id, name in tag_names.items():
                        if name == tag_name and tag_id in exif:
                            return exif[tag_id]
                    return None

                camera_fields = {
                    "Make": "Camera manufacturer",
                    "Model": "Camera model",
                    "LensModel": "Lens",
                    "Software": "Software",
                    "DateTimeOriginal": "DateTimeOriginal (EXIF)",
                    "DateTimeDigitized": "DateTimeDigitized (EXIF)",
                    "DateTime": "DateTime (EXIF)",
                    "ExposureTime": "Exposure time",
                    "ISOSpeedRatings": "ISO",
                    "FNumber": "Aperture (f-number)",
                    "FocalLength": "Focal length (mm)",
                    "Orientation": "Orientation",
                    "Artist": "Artist field (not verified identity)",
                }
                for tag_name, label in camera_fields.items():
                    value = exif_value(tag_name)
                    if value is not None and label not in {f.key for f in output.fields}:
                        output.add(label, _format_exif_value(value), source="Pillow EXIF")
                    if value is not None and tag_name in {"DateTimeOriginal", "DateTimeDigitized", "DateTime"}:
                        output.add_timestamp(
                            label,
                            _format_exif_value(value),
                            source="EXIF",
                            method="Pillow EXIF tag read",
                            category="Image EXIF",
                            confidence="Medium",
                        )

            output.add("Image dimensions", f"{image.width} × {image.height}", source="Pillow")
    except Exception as exc:
        output.fail(f"Metadata extraction failed: {exc}")
        return output

    if EXIFREAD_AVAILABLE:
        try:
            with open(file_path, "rb") as handle:
                tags = exifread.process_file(handle, details=False, strict=False)
            if tags:
                output.add("ExifRead tags read", len(tags), source="ExifRead", value_type="integer")
                for key in ("Image Make", "Image Model", "EXIF DateTimeOriginal", "EXIF DateTimeDigitized"):
                    if key in tags:
                        output.add(f"{key} (cross-check)", str(tags[key]), source="ExifRead")
                output.notes.append("ExifRead was used as a read-only cross-check of selected EXIF tags.")
        except Exception as exc:
            output.warn(f"ExifRead cross-check failed: {exc}")

    output.notes.append("EXIF fields are self-reported by the image and can be edited; they are not proof of capture time or location.")
    return output
