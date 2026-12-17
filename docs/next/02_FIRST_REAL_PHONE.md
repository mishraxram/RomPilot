# Step 2: first real phones

Simulators only prove the code agrees with our own assumptions. This step tests the assumptions.

## You do
- Scan 10 phones belonging to consenting people, across at least 4 brands. Scanning writes nothing.
- Buy one spare, carrier-free, unlockable reference phone. Confirm its current firmware and anti-rollback notes first. Never use a daily phone.

Capture raw fixtures on Kali, then redact before committing:
```bash
sudo apt install -y adb fastboot
adb shell getprop | sed -E 's/^(\[[^]]*(serial|imei|meid|mac)[^]]*\]: \[).*\]$/\1REDACTED]/I' > fixture.txt
```
Read the file yourself before committing; a filter can miss identifiers.

## Agent does
1. Turn each fixture into a parser test. Every wrong or missing field is a bug.
2. Add a "Share redacted report" button with a preview.
3. Write the first recipe from primary sources only, marked `experimental`, and sign it with the offline key (you run the signing).
4. Record unknown properties as unknown. Never guess.

## Acceptance criteria
- 10 real scans; zero write commands observed in logs.
- Codename and model correct on all 10.
- The reference phone gets the right verdict from a production-signed recipe.
- Every parser fix has a fixture that failed before it.
