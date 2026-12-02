# Trip planner

A shared trip calendar and expense log for a small group. Plain HTML and JavaScript, no build step.

- `index.html`: the app
- `sw.js`: keeps a copy on the phone so it opens without signal
- `vendor/supabase.js`: Supabase client (MIT licence)
- `supabase/setup.sql`: database tables and access rules, run once in the Supabase SQL editor

The trip data lives in Supabase, not in this repository. Only devices that entered the group code can read or change it.
