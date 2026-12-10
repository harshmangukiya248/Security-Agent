# Add a health endpoint

## Goal
Expose a lightweight health-check route so operators and uptime monitors can verify the service is running.

## Acceptance criteria
- GET /api/health returns HTTP 200 with JSON `{"status":"ok"}`
- The route requires no authentication and reveals no secrets, versions or configuration
- Non-GET methods return 405

## Constraints
- Follow the existing API route conventions and response envelope in this repository
- Do not add dependencies

## Notes
Keep it minimal; one route file plus whatever the repo's conventions require.
