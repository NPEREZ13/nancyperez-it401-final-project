# ThreatLense evaluation with two test users

Allow about 10–15 minutes per person. Both tasks use search and saved records. Ask permission before taking notes or capturing the screen. Use the same briefing and time each person separately.

## Set up two browser sessions

1. Open `http://127.0.0.1:5000` in separate browser profiles for P1 and P2. Sign each profile in with its own permitted Google test account. In each profile, find **Acquisition account ID** under **Explore → Search my threats → View search activity**.
2. Use the Wikipedia **Data Breach** collection for both users. The live verification account contained 12 saved rows, including **ADT (2026)**, **Aura (2026)**, and **Canvas (2026)**. These work well for comparing source attribution, incident descriptions, and unknown severity. Import up to 12 rows into each participant's account using their own acquisition ID. Set `WIKIMEDIA_CONTACT` in `.env` to your operator email or HTTPS contact URL first. Check the result count and record names in each profile before the session, since Wikipedia can change.

   ```powershell
   $participantOwner = Read-Host 'This participant’s acquisition account ID'
   python -m flask --app app:create_app acquire-threats wikipedia --owner-sub $participantOwner --limit 12 --apply
   ```

3. Confirm that each account returns at least 11 matching `data breach` records and has one source link participants can open. Begin at **Explore → Search my threats** in each profile. Leave **Summarize results** untouched throughout the session.

## Participant task sheet

1. **Find and assess an acquired threat.** Search for `data breach`, filter to **Data Breach**, and sort alphabetically. Find **ADT (2026)**, **Aura (2026)**, **Canvas (2026)**, or another attributed result. Identify the provider, open its source link, and explain what the record reports. Identify one missing detail, such as severity or mitigation, and say what extra evidence would help you assess it. Observe whether the participant can find attribution and distinguish the report from an assessment.
2. **Recover from an empty search and explain the activity log.** Submit `presentation-no-match`, then return to a matching `data breach` search and move to the next page. Open **View search activity**. Point out your submission with **0** results and your separate **Pagination** event. Explain one field on the pagination row and what information about the search the activity view leaves out. Observe whether the participant can recover without help and interpret the activity rows.

## Facilitator observation template

Use a fresh copy for each session. Use participant codes P1 and P2 in the final notes. Start timing when the participant begins each task and mark completion as independent, assisted, or incomplete. Record concrete actions or short quotations with permission.

| Session field | Observation |
| --- | --- |
| Participant code | |
| Date and test scope label | |
| Browser / device | |
| Dataset date and starting match count | |

| Task | Completion and time | Hints or difficulties | Observed action or participant explanation |
| --- | --- | --- | --- |
| Find an acquired threat, identify the provider, and explain a missing detail | | | |
| Recover from an empty search and identify both activity event types | | | |

| Follow-up field | Observation |
| --- | --- |
| Record and evidence the participant cited | |
| What the participant expected to see in search activity | |
| Optional participant comment about search or evidence | |
| Follow-up question or usability issue to check | |

After both sessions, tally independent and assisted completions by task and summarize observed obstacles. Two participants can surface usability issues in this exercise. No participant sessions have been recorded for this final submission yet.
