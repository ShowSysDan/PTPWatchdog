# Writing style: ASD-STE100 Simplified Technical English (Issue 9)

All text that people read in PTPWatchdog follows ASD-STE100 Simplified Technical
English (STE), Issue 9 (2025-01-15). This file tells you how to apply it to this
application. It is the guide of 321Theater, with a glossary for PTPWatchdog. It
does not replace the standard. Refer to the standard for the full rules and the
full dictionary.

Run the checker after you change text:

```bash
python3 tools/check_ste.py README.md CHANGELOG.md app/templates/*.html app/routes/*.py app/services/*.py app/static/js/app.js netd/*.py
```

The checker reads the word table in this file (section "Words to replace"). It
shows each word that is not approved, the approved alternatives, and each sentence
that is too long. It cannot see grammar, voice or meaning. Read your text again
after the checker is clear.

---

## 1. Which text must obey STE

| Text | STE |
|------|-----|
| Help text, hints, notes, descriptions and empty-list text on a page | Yes |
| Tooltips and placeholders that are sentences | Yes |
| Confirmation dialogs (`data-confirm`) and messages (`flash()`, errors) | Yes |
| Errors of the root helper (`NetError`), because the pages show them | Yes |
| Questions and messages of `install.sh`, `update.sh` and `manage.py` | Yes |
| README.md, and CHANGELOG.md from version 2.0.0 | Yes |
| Short labels: buttons, menu items, column headings, field names | Keep. STE counts a label as one word (rule 8.6). Change a label only when it is not clear, and then change all text that refers to it |
| Text in quotes or italics that shows a label or a value on the screen | Keep as it is (rule 8.6) |
| CHANGELOG.md 1.0.0, `docs/HANDOFF.md` | Keep. They are a record |
| CLAUDE.md, code comments, log and syslog lines, event names | Not necessary |

---

## 2. Rules that you use most

### Words (section 1)

- Use approved words, technical nouns and technical verbs only (rule 1.1).
- Use an approved word only as its part of speech (rule 1.2). For example,
  "test" is a noun. Write "Do a test of the connection", not "Test the
  connection".
- Use one approved meaning for each word (rule 1.3).
- Use one technical noun for one item (rule 1.11). Refer to the glossary in
  section 3.
- Use American English spelling (rule 1.14): color, organization, canceled,
  catalog, gray.

### Multi-word nouns (section 2)

- Do not use more than three words in a multi-word noun (rule 2.1).
  Write "the time of the first performance", not "first performance start
  time".

### Verbs (section 3)

- Use these tenses only: simple present, simple past, simple future
  (rule 3.2). Do not write "has been saved" or "is loading". Write "The
  show is saved", "Loading..." (label), or "The page loads the data".
- Use the past participle as an adjective only: "the archived show"
  (rule 3.3).
- Do not use "-ing" words as verbs (rule 3.5). "Saving..." as a status
  label is a label.
- Use the active voice (rule 3.6). Write "The server keeps the file", not
  "The file is kept". You can use the passive voice in descriptions only
  when you do not know who or what does the action.

### Sentences (sections 4, 5, 6)

- Write one instruction in each sentence (rule 5.2).
- Instructions: imperative, 20 words or less (rules 5.1, 5.3).
  "Select a venue." "Click Save."
- Descriptions: 25 words or less (rule 6.3). Not more than six sentences in
  a paragraph (rule 6.6). One topic in a paragraph (rule 6.5).
- When there is a condition, put it first, then a comma, then the command
  (rule 5.4): "If the show has no date, add a performance."
- Do not omit words (rule 4.2). Keep "the", "a" and "that". Do not use
  contractions: write "do not", "cannot", "it is".
- Use a vertical list for complex text (rule 4.3).
- Do not use a semicolon (rule 8.1). Make two sentences.

### Notes, warnings and cautions (sections 5, 7)

- A note gives information, not an instruction (rule 5.5).
- A warning tells of a risk to people. A caution tells of a risk of damage
  or data loss. In this application, a caution is usually about data loss:
  start with the command, then give the result. "Do not close this page
  before the upload is complete. If you close it, the file is not saved."

### General recommendations

- Do not use Latin abbreviations (GR-6): write "for example", not "e.g.",
  and "that is", not "i.e.". Do not use "etc." Give the full list, or write
  "and other items".
- Use a noun again in place of "it" or "this" when the reader can think of
  two items (GR-3, GR-4).
- Use inclusive language (GR-7): "they", "the user", "the person".
- Do not write "please". It is not necessary.

---

## 3. Glossary of this application

### 3.1 Technical nouns (rule 1.5)

Use these nouns. Do not use a different noun for the same item (rule 1.11).

| Use | Do not use |
|-----|-----------|
| network (one PTP network that PTPWatchdog monitors) | zone, segment |
| listener (the item that receives PTP on one interface) | watcher (only the program thread), sensor |
| VLAN, interface, port, link | NIC, adapter |
| management interface, management address | main interface, admin IP |
| leader, grandmaster | master, clock master |
| incident (counts for the limit), event (one line in the log) | error, alarm |
| down, up, stable (the status of a network) | bad, good, OK |
| test alert, push URL, monitor (in Uptime Kuma) | probe |
| network helper (the root service) | daemon, agent |
| admin, user | superuser (only for PostgreSQL) |
| access list (of 321Theater) | whitelist, permissions |
| event log, syslog, journal | logs (only for all of them together) |
| default (the value of a setting before you change it) | standard value |
| firewall, rule, schema, database, token, heartbeat | |

### 3.2 Technical verbs (rule 1.12, category 2: computer processes)

click, connect, copy, ignore, import, install, listen, monitor, open, pause, reload,
restart, resume, save, select, sign in, sign out, start, stop, type, update, write.

Use an approved verb when there is one (rule 1.12): write "show", not "display".

---

## 4. Words to replace

The checker reads this table. Column 1 is the word that is not approved (in
its base form). Column 2 gives the approved words to use. Column 3 is a
note. Words that are technical verbs in section 3.2 are not in this table.

<!-- ste-table-start -->
| Not approved | Use | Note |
|---|---|---|
| ability | can | |
| able to | can | "be able to" |
| accessible | can open, can see | |
| achieve | get | |
| acquire | get | |
| actual | real value, the value that... | |
| actually | (omit) | |
| additional | more | |
| affect | change, have an effect on | |
| allow | let | |
| already | in progress, before, at this time | |
| amount | quantity | money: "cost", "price", "total" |
| another | a different, one more, again | |
| anyway | (omit) | |
| apparent | see, find | |
| appear | show, be shown, come into view | |
| approve | give approval, approval | label "Approve" is a label |
| approximately | about | |
| arrive | get to | |
| ask | tell, select (for a choice) | a question to a person: "tell them to..." |
| assign | give | |
| assume | think | |
| attachment | attached file, file | |
| attempt | try | |
| avoid | prevent | |
| aware | know | |
| beside | adjacent to, next to | |
| beyond | more than, after | |
| big | large | |
| both | the two, all | |
| bring | move, put | |
| build | make | |
| call | tell, use (code) | "call" a person: "telephone" |
| capable | can | |
| carry | move, keep | |
| case | condition | "in this case" → "in this condition" or "if" |
| certain | specified, some, sure | |
| choice | selection, alternative | |
| choose | select | |
| combine | put together, mix | |
| complete | full, all, completed | "complete" is approved as a verb |
| confirm | make sure | label "Confirm" is a label |
| consider | think about | |
| convert | change | |
| cover | include | |
| create | make, add | |
| current | the... at this time, live | technical noun "current" is electricity only |
| currently | at this time | |
| decide | select, make a decision | |
| deliver | supply, send | |
| depend | if | "depends on" → "if" |
| destroy | break, remove for all time | |
| determine | find, calculate | |
| differ | is different | |
| disappear | go out of view | |
| display | show | noun "display" is approved |
| don't | do not | rule 4.2 |
| can't | cannot | rule 4.2 |
| won't | will not | rule 4.2 |
| isn't | is not | rule 4.2 |
| doesn't | does not | rule 4.2 |
| didn't | did not | rule 4.2 |
| it's | it is | rule 4.2 |
| you'll | you will | rule 4.2 |
| you're | you are | rule 4.2 |
| there's | there is | rule 4.2 |
| that's | that is | rule 4.2 |
| wasn't | was not | rule 4.2 |
| aren't | are not | rule 4.2 |
| haven't | did not, is not | rule 4.2 |
| hasn't | did not, is not | rule 4.2 |
| couldn't | cannot | rule 4.2 |
| shouldn't | must not | rule 4.2 |
| wouldn't | cannot | rule 4.2 |
| drop | remove, decrease | noun "drop" is approved |
| due | because of | |
| early | before the time | |
| e.g. | for example | GR-6 |
| either | one of, or | |
| enough | sufficient | |
| ensure | make sure | |
| entire | full, all | |
| especially | most of all | |
| etc. | and other items | GR-6 |
| even | (omit), also | |
| every | all, each | |
| exact | accurate, correct | |
| exactly | accurately, fully | |
| exceed | is more than | |
| exist | be | "if the file exists" → "if there is a file" |
| expect | think, possible | |
| extra | more | |
| extract | remove, get | technical noun "AI Extract" is a label |
| fail | do not operate correctly, failure | "if the send fails" → "if the send is not successful" |
| failed | not successful | |
| feature | function | |
| few | some, a small number of | |
| final | last | label "Final Invoice" is a label |
| finish | complete | noun "finish" is approved |
| fix | repair, correct | |
| force | push, make | |
| fresh | new, clean | |
| further | more | |
| gather | collect | |
| generate | make | |
| handle | use, do, process | |
| happen | occur | |
| hence | thus | |
| however | but | |
| i.e. | that is | GR-6 |
| immediate | immediately | |
| indicate | show | |
| inform | tell | |
| inside | in | |
| instead | (use a different sentence) | "instead of X, do Y" → "do Y, not X" |
| issue | problem | |
| just | (omit), only, immediately | |
| kind | type | |
| later | then, after | |
| least | minimum | "at least" → "minimum" |
| leave | keep, go from | |
| like | such as, the same as | |
| little | small | |
| lose | not keep | |
| lost | not kept | |
| main | primary | |
| maintain | keep | |
| manage | control, do the work | |
| match | agree with, be the same as | |
| matter | (use a different sentence) | |
| may | can, possibly | |
| mean | show, tell | "this means" → "thus" |
| mention | give, refer to | label "mention" (an @mention) is a technical noun |
| might | can, possibly | |
| miss | not find, not see | |
| modify | change | |
| need | necessary, must | "you need to" → "you must" |
| never | do not ... at any time, not | |
| normal | usual, correct | |
| normally | usually | |
| note | record, write | noun "note" is a technical noun here |
| notice | see | |
| now | at this time, then | |
| obtain | get | |
| often | frequently | |
| old | previous, earlier | |
| once | when, one time, after | |
| order | sequence | |
| original | initial, first | |
| otherwise | if not | |
| outside | out of, not in | |
| over | more than, above, on | |
| own | (omit), that it has | |
| partial | part of | |
| pass | go, give | |
| past | after | |
| people | persons, personnel, users | |
| per | for each, refer to | |
| perform | do | |
| permit | let | "permitted" (adj) is approved |
| place | put, position, area | |
| please | (omit) | |
| prefer | (use a different sentence) | |
| present | show, give | |
| press | push, click (a button) | press is a technical verb for a key: "press Enter" |
| probably | possibly | |
| proceed | continue | |
| produce | make, give | |
| prompt | show a message | |
| provide | give, supply | |
| purpose | function, why | |
| quick | quickly, short | |
| quite | (omit) | |
| rather | (use a different sentence) | |
| reach | get to | |
| ready | prepare, prepared | |
| real | (use a different sentence) | |
| really | (omit) | |
| reason | cause, because of | |
| reduce | decrease | |
| regard | (use a different sentence) | |
| remain | stay | |
| remember | keep, make sure | |
| repeat | do again | |
| require | necessary, must | |
| required | necessary | |
| retain | keep | |
| return | go back, give back, send | |
| reuse | use again | |
| review | examine, inspection | |
| run | operate, start, do | "the job runs" → "the job operates" or "starts" |
| seem | (use a different sentence) | |
| separate | different, isolated | |
| several | some | |
| should | must, if | |
| similar | equivalent | |
| simple | easy | |
| simply | (omit) | |
| single | one | |
| so | thus, to (purpose) | |
| soon | in a short time | |
| specific | specified, applicable | |
| state | condition, tell | |
| still | continue to, stay | |
| store | keep | technical verb "store" for data is OK |
| submit | send | |
| suggest | tell, show | |
| support | let, can use, hold | |
| take | get, use, it is necessary to | |
| therefore | thus | |
| though | but | |
| track | monitor, record | |
| twice | two times | |
| under | below, in | |
| upon | on, when | |
| usage | use | |
| valid | correct, applicable | |
| verify | make sure | |
| via | through | |
| view | see, look at | noun "view" is approved |
| visible | can see | |
| way | procedure, method | |
| whether | if | |
| whole | full, all | |
| within | in | |
| would | can, will | |
| wrong | incorrect | |
| yet | but, at this time | "not yet" → "not at this time" |
<!-- ste-table-end -->
