from flask import Flask, make_response, render_template_string
import secrets

app = Flask(__name__)

# Global reused nonce to simulate misconfiguration
GLOBAL_REUSED_NONCE = secrets.token_urlsafe(16)


def make_csp_header(nonce: str) -> str:
    """
    Build a simple CSP header using a given nonce.

    In real deployments you would also include script-src host sources,
    default-src, etc. Here we keep it minimal for clarity.
    """
    return f"script-src 'nonce-{nonce}'"


@app.route("/")
def index():
    """
    Landing page that links to each sandbox mode.
    """
    html = """
    <html>
      <head><title>CSP Nonce Sandbox</title></head>
      <body>
        <h1>CSP Nonce Sandbox</h1>
        <ul>
          <li><a href="/unique">/unique</a> - Per-response unique nonce</li>
          <li><a href="/reused">/reused</a> - Globally reused nonce</li>
          <li><a href="/inject">/inject</a> - Simulated attacker injection using reused nonce</li>
        </ul>
      </body>
    </html>
    """
    resp = make_response(html)
    return resp


@app.route("/unique")
def unique_mode():
    """
    Mode A: Per-response unique nonce.
    Each response generates a fresh nonce and uses it consistently.
    """
    nonce = secrets.token_urlsafe(16)
    template = """
    <html>
      <head>
        <title>Unique Nonce Mode</title>
      </head>
      <body>
        <h2>Unique Nonce Mode</h2>
        <p>This page uses a fresh nonce for this response only.</p>
        <script nonce="{{ nonce }}">console.log("Unique mode script running");</script>
      </body>
    </html>
    """
    html = render_template_string(template, nonce=nonce)
    resp = make_response(html)
    resp.headers["Content-Security-Policy"] = make_csp_header(nonce)
    return resp


@app.route("/reused")
def reused_mode():
    """
    Mode B: Global reused nonce.
    All responses share a single, long-lived nonce value.
    This simulates a misconfigured server.
    """
    nonce = GLOBAL_REUSED_NONCE
    template = """
    <html>
      <head>
        <title>Reused Nonce Mode</title>
      </head>
      <body>
        <h2>Reused Nonce Mode</h2>
        <p>All responses share a single global nonce. This is unsafe.</p>
        <script nonce="{{ nonce }}">console.log("Reused mode script running");</script>
      </body>
    </html>
    """
    html = render_template_string(template, nonce=nonce)
    resp = make_response(html)
    resp.headers["Content-Security-Policy"] = make_csp_header(nonce)
    return resp


@app.route("/inject")
def inject_mode():
    """
    Mode C: Simulated attacker injection using the known reused nonce.

    In a real attack, an adversary who learns the reused nonce could craft
    an injected script that passes the CSP check. Here we simulate that
    behavior in a controlled sandbox.
    """
    nonce = GLOBAL_REUSED_NONCE
    injected_script = f'<script nonce="{nonce}">alert("Bypass succeeded!");</script>'
    html = f"""
    <html>
      <head>
        <title>Injection Demo</title>
      </head>
      <body>
        <h2>Injection Demo (Reused Nonce)</h2>
        <p>If CSP uses a reused nonce, an attacker who learns it can inject
           a script that the browser accepts.</p>
        {injected_script}
      </body>
    </html>
    """
    resp = make_response(html)
    resp.headers["Content-Security-Policy"] = make_csp_header(nonce)
    return resp


if __name__ == "__main__":
    # Run locally: python app.py
    # Then open http://127.0.0.1:5000 in your browser.
    app.run(host="127.0.0.1", port=5000, debug=True)
