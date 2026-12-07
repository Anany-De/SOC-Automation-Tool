"""Export the synthetic AegisSOC portfolio dashboard for static hosting."""

import asyncio
import json
from pathlib import Path

import httpx

from soc_auto.api.app import create_app

DESTINATION = Path("docs/index.html")


async def export() -> None:
    app = create_app(portfolio_demo=True)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://portfolio"
        ) as client:
            async def get(path: str) -> httpx.Response:
                response = await client.get(path)
                response.raise_for_status()
                return response

            paths = (
                "health", "stats", "alerts", "blocklist", "incidents", "playbooks", "rules",
            )
            snapshot = {
                f"/api/v1/{path}": (await get(f"/api/v1/{path}")).json()
                for path in paths
            }
            for incident in snapshot["/api/v1/incidents"]["incidents"]:
                path = f'/api/v1/incidents/{incident["incident_id"]}'
                snapshot[path] = (await get(path)).json()
            html = (await get("/")).text

    # Escape the HTML script boundary even if an event includes markup.
    payload = json.dumps(snapshot, separators=(",", ":")).replace("<", r"\u003c")
    marker = "const portfolioSnapshot = null;"
    if html.count(marker) != 1:
        raise RuntimeError("Dashboard snapshot marker is missing or duplicated")
    html = html.replace(marker, f"const portfolioSnapshot = {payload};", 1)
    html = html.replace('  <link rel="manifest" href="/manifest.webmanifest" />\n', '')
    DESTINATION.parent.mkdir(parents=True, exist_ok=True)
    DESTINATION.write_text(html, encoding="utf-8")
    DESTINATION.with_name(".nojekyll").touch()


if __name__ == "__main__":
    asyncio.run(export())
