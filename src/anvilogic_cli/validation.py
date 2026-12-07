"""Value-free diagnostics shared by model, contract, and export validation."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from jsonschema.exceptions import ValidationError

MESSAGES = {
    "additionalProperties": "Additional properties are not allowed.",
    "anyOf": "Value does not satisfy any allowed schema.",
    "const": "Value differs from the required constant.",
    "enum": "Value is not one of the permitted values.",
    "format": "Value does not match the required format.",
    "required": "Missing required property.",
    "not": "Value satisfies a forbidden schema.",
    "oneOf": "Value must satisfy exactly one allowed schema.",
    "pattern": "Value does not match the required pattern.",
    "type": "Value is not of the required type.",
    "uniqueItems": "Array items must be unique.",
}
BOUNDED_CONSTRAINTS = {
    "exclusiveMaximum", "exclusiveMinimum", "maximum", "minimum", "multipleOf",
    "maxItems", "minItems", "maxLength", "minLength", "maxProperties", "minProperties",
}
JSON_TYPES = {"array", "boolean", "integer", "null", "number", "object", "string"}


@dataclass(frozen=True)
class ValidationIssue:
    path: str
    message: str
    validator: str


def validation_issues(errors: Iterable[ValidationError]) -> list[ValidationIssue]:
    """Keep schema-declared locations and constraints; omit values and dynamic object keys."""
    issues: list[ValidationIssue] = []
    for error in errors:
        schema_path = list(error.absolute_schema_path)
        declared = {
            schema_path[index + 1]
            for index, part in enumerate(schema_path[:-1])
            if part == "properties" and isinstance(schema_path[index + 1], str)
        }
        path = "$"
        for part in error.absolute_path:
            if isinstance(part, int):
                path += f"[{part}]"
            elif part in declared and part.isidentifier():
                path += f".{part}"
            else:
                path += "[property]"
        keyword = error.validator
        message = MESSAGES.get(keyword, "Value violates a schema constraint.")
        if keyword in BOUNDED_CONSTRAINTS:
            message = f"Value violates the {keyword} constraint."
        elif (
            keyword == "type"
            and isinstance(error.validator_value, str)
            and error.validator_value in JSON_TYPES
        ):
            message = f"Value is not of type '{error.validator_value}'."
        validator = keyword if keyword in MESSAGES or keyword in BOUNDED_CONSTRAINTS else "schema"
        issues.append(ValidationIssue(path=path, message=message, validator=validator))
    return sorted(issues, key=lambda issue: (issue.path, issue.validator, issue.message))
