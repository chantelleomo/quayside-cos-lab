# Self-tests

Optional. These check that every login works through the WAF and that the planted flaws are reachable. They read like spoilers, so skip them if you want to find things yourself.

    pip install playwright pyotp requests && playwright install chromium
    python tests/browser_logins.py
    python tests/api_checks.py

Both change data (one promotes a user to admin), so reset the lab from the console's Tools tab afterwards.
