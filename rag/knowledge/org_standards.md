---
source: CodeGuardian Sample Organisation Coding Standards v1
---
## ORG-001 Naming
<!-- meta: rule_id=ORG-001; mandatory=true; topic=naming; language=python -->
Functions and variables use descriptive snake_case names (PEP 8). Single-letter names are only allowed for loop indices.

## ORG-002 Error handling
<!-- meta: rule_id=ORG-002; mandatory=true; topic=error-handling; language=python -->
Never swallow exceptions. Catch the narrowest exception type, log it with the correlation id and re-raise or return an explicit error.

## ORG-003 Logging
<!-- meta: rule_id=ORG-003; mandatory=true; topic=logging -->
Use the structured logger, never print() in library code. Never log secrets or personal data.

## ORG-004 Dependency policy
<!-- meta: rule_id=ORG-004; mandatory=true; topic=dependencies -->
All dependencies are pinned and audited weekly. Packages with known critical or high CVEs must be upgraded before merge.

## ORG-005 Function size and complexity
<!-- meta: rule_id=ORG-005; mandatory=false; topic=maintainability -->
Functions should be under 50 lines, take at most 6 parameters, nest at most 4 levels and keep cyclomatic complexity at or below 10. Avoid duplicated code, wildcard imports, globals and dead code.
