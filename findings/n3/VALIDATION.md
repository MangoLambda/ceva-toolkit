# Completing the N3 instruction inventory

Use this procedure to answer three separate questions for every form. What does it encode? Which effects have been measured on hardware? In which original packet contexts do those measurements hold? The [initial hardware screen](HARDWARE-SCREEN.md) is a starting point. A matched example leaves work open.

## 1. Freeze the inventory and define the denominators

Use [the reference digest](summary.json), target N3 01.00.0900 and the precise scanner revision. Record the image digest, section map, load addresses, cell order, packet splitting rules and source revisions. Rebuild with the [offline workbench](../../research/README.md) in a private study directory. Compare two independently generated indexes at section, byte PC and one-based slot. Stop on changed bytes, gaps, duplicate keys or inconsistent boundaries. Preserve prior IDs and an explicit old-to-new mapping when splitting or merging a form.

| Current disposition | Distinct slot encodings | Standalone occurrences | First review |
|---|---:|---:|---|
| Exact isolated hardware sample | 1,779 | 2,848 | Missing effects and counterexamples |
| Unresolved main standalone | 5,037 | 8,428 | Operand and operation inference |
| Other named standalone | 574 | 1,707 | Re-encode and check readback feasibility |
| Control or system state | 818 | 2,444 | Original-context observation |
| Memory context | 280 | 579 | Address and side-effect proof |
| Standalone only in loader | 78 | 107 | Loader-specific evidence |
| Provisional standalone | 6 | 225 | Resolve field or loop semantics |
| Padding or delay | 1 | 5,066 | Scheduling evidence |
| Bundle only | 9,965 | 0 | Full owner packet |
| **Total** | **18,538** | **21,404** | |

These are mutually exclusive starting categories. Of 8,573 standalone encodings, 6,794 lack a direct sample. Across all forms, 16,759 lack a direct standalone sample. A standalone test may be meaningless for a fragment. Do not turn 16,759 into a raw execution queue.

There are 44,986 slot occurrences in 29,034 packets. The 7,630 parallel packet occurrences contain 23,582 slots and 6,810 distinct whole packet strings. Exactly 1,575 forms occur in both contexts. A normalized slot can differ from its raw bits in the packet. Never concatenate normalized slots to reconstruct the original.

The public atlas covers 13,365 unknown slot forms, 20 unnamed fields, one loop hypothesis and 58 omitted prefixes. The prefixes have 113 occurrences outside the slot denominator. The unknown forms partition into 800 sampled, 5,037 open main standalone, 18 loader standalone and 7,510 bundle-only. Test section and standalone status on the **same occurrence**. For example, the main site of `B3B6 001E` is bundled and its standalone site is in the loader.

## 2. Keep separate records for families, forms, occurrences and experiments

Use immutable source evidence and append revisions to the review log. Put original image material, logs and session identities in private storage. The public [queue generator](../../scripts/check_n3_screen.py) is a projection of the atlas. It cannot reproduce the full private packet inventory.

| Record | Required key | Minimum contents |
|---|---|---|
| Family rule | rule ID and revision | unit, length, fixed bits, variable masks, constraints, aliases, effects, alternatives, counterexamples |
| Encoding | image digest, scope, normalized cells | family revision, known and unknown bit masks, confidence per field, route, examples, next question |
| Occurrence | image digest, section, byte PC, slot | raw owner packet reference, slot order, prefix ownership, predicate, modes, producers, consumers |
| Context | image digest, whole packet, state assumptions | ordered members, unit conflicts, register aliases, memory ranges, live inputs and outputs |
| Model | rule revision, formula ID | width, signedness, extension, rounding, saturation, flags, preconditions, observables |
| Trial | suite digest, slot, program digest | target identity, initial state, predicted signatures, controls, readback mask, expected clobbers |
| Measurement | private attempt ID, trial key | actual values, receipt and recovery evidence, discrepancies, fitted models, excluded reason |
| Decision | subject ID and revision | previous and new state, claim, evidence references, reviewer, unresolved effects, next experiment |

Track **interpretation** as unclassified, structural role, proposed fields, modeled operation or reviewed rule. Track **evidence** independently as static, offline replay, hardware sampled, discriminated on hardware or confirmed in original context. Mark blocked and contradicted work explicitly, with a reason and a test that would reopen it. A family promotion cannot promote an untested encoding. A packet observation cannot assign a result to one slot without a control.

## 3. Resolve boundaries before assigning arithmetic

1. Retain separate main and loader occurrence lists. Verify packet length, extension counts, parallel markers, order, unit availability and the next instruction boundary at every occurrence. Reconcile the 58 prefix forms first where ownership is uncertain.
2. For each prefix or short field, compare attachment to each legal owner with the independent-operation hypothesis. Require full packet round-trip and consistent downstream operand use. Mark unresolved ownership as a blocker. Record a proven fragment against its owner and remove it from standalone scheduling.
3. Group by unit, length and invariant bits. Vary one field at a time where natural pairs exist. For each bit, record evidence for opcode, source, destination, immediate, extension, predicate, mode or unknown. Preserve bits that never vary as untested. Split clusters when the same mask predicts incompatible effects.
4. Trace definitions and consumers within the same section and feasible paths. Record reads before writes, killed destinations, loop-carried values, branch conditions, memory ranges and implicit state. Compare unrelated functions or loops. A repeated sequence in one unrolled loop is one source of evidence.
5. Reserve a whole function, loop or independent occurrence group before fitting. Report training and held-out counts, exceptions and counterexamples. If there is only one context, label the generalization untested. Cross-profile matches support a hypothesis only.

## 4. Choose an observation route before generating tests

Treat all new effects as unresolved until reviewed. A name, high confidence score or common opcode prefix is insufficient. When routes overlap, apply every relevant restriction.

| Route | Required proof or fixture | Evidence needed to advance |
|---|---|---|
| Scalar, vector, arithmetic | Bound all explicit and implicit writes. Preserve live pointers and modes. Use independent, poisoned destinations. | Exact output and unchanged sentinels. Test operand order, carry, sign, aliasing, lane order and width. |
| Predicate or compare | First calibrate a known producer and independent, nonbranching readout for both predicate outcomes. | Complementary inputs, both initial predicate states, target and neighboring predicate readbacks, disabled control and unchanged data. |
| Accumulator, mode or step registers | Prove register identity and a readback independent of the operation. Keep addressing and output stride independent. | Separate upper and lower parts, preserve unrelated state, contrast modes. If only a low word is observable, narrow the claim. |
| Load or store | Prove every possible address, width, alignment, stride, post-update and alias falls inside dedicated guarded scratch. Establish initial and final pointer values. | Compare every touched byte and guard, untouched neighbors, register results and pointer deltas. No original addresses or ambiguous accesses. |
| Parallel packet | Review every member together. Preserve full bytes and order. Account for shared inputs, forwarding, simultaneous writes, predicates and side effects. | Independent input contrasts, calibrated member controls where legal, joint outputs and preserved state. Otherwise require a separately reviewed context observer. |
| Control, stack, loader, system or unknown effects | Use static evidence and, if available, a separately reviewed non-invasive observer of normal execution. Never transplant these into the arithmetic runner. | Exact PC and packet, relevant pre/post state and observed successors, stack changes or loop counts. Leave unavailable observations blocked. |
| Padding, latency and scheduling | Separate timing study with known safe producer and consumer, controlled spacing and an independent reference. | Repeated pass/fail boundary at specified modes, unit and clock. A numerical match alone proves no timing property. |

An original-context observer is a separate capability. Until one is available, record context-dependent forms as blocked. Do not assume the current fixed-suite bench can observe every flag, pointer, packet or control transfer.

## 5. Define competing models and select informative inputs

Write at least one plausible alternative per disputed effect. Use an independent scalar oracle with explicit masks and extension rules. Include no-write, copy and reversed sources. Test zero, ±1, sign transitions, minimum and maximum, carry and borrow, halfway rounding, saturation, lane tags, selected aliases, predicate true and false, and mode changes where valid. Include low-only and full-width interpretations for immediates.

For each admissible input, compute the predicted observable tuple for every model **before** reading hardware. Use only observable bits. For each pair of models, mark the inputs where those tuples differ. Choose the smallest subset covering every separable pair for small panels. For larger panels use greedy coverage followed by deletion of redundant inputs and report that it is an approximation. Keep pairs with identical signatures tied. A different output channel or related encoding may be necessary. Never break ties by popularity.

Pack 60 reviewed slots per suite. Include independent controls and boundary trials where they matter. Use spare slots for targeted retests, not artificial coverage. Mix only compatible fixtures. Separate exploratory forms from established controls when a mismatch would invalidate the session. Measure end-to-end time including recovery separately from dispatch time.

**Worked example.** For `B3C9 09A3`, x = `136AC587` and y = `FFEF8321` distinguish 2x + y from x + 2y. The observed `26C50E2F` rejects the latter. Keep the original failed prediction, replay unchanged program bytes with the revised model, then use a new overflow case to distinguish wrap and saturation. This does not decide flags or behavior under parallel issue.

## 6. Qualify each exact target offline

1. Name the encoder and its accepted operand domain. Independently decode the complete emitted cells and compare them with the chosen standalone witness or full packet. Check length, issue slot, constant extension, neighboring packet boundaries and byte order. Reject a match inside a helper, shared suffix, extension or another instruction.
2. Enumerate all possible reads, writes, modes, predicates, aliases, pointer changes and memory touches. Reject unbounded effects. Check saved live registers, output stride, restore order and all scratch guards. Do not treat an unknown operation as a no-op.
3. Compare a separate oracle, strict simulator and mock transport for every case. Inject a wrong prediction, changed cell, changed guard and stale suite ID. Each must fail the corresponding check. Resolve disagreements before registration.
4. Freeze the source revision, suite digest, per-slot program digest, input vectors, reference words, observability masks, model forecasts and controller build. Verify that the measured target occurs in the intended role. Require independent review of the effects and package. Use a new ID for any changed package.
5. Run native offline preparation and recheck frozen artifacts before dispatch. The public toolkit alone does not provide the private N3 hardware integration. Keep both hardware abstraction layers opaque.

## 7. Run and recover on an attended bench

Use only an approved, fixed RAM-only package and its supervised runner. Verify exact device, firmware, transport, no competing owner, stock digital idle, stable power and cooling, aircraft and transmitters off, and a continuously present operator. Run one suite at a time. Keep power and USB connected through recovery.

For this N3 campaign, require fresh independent battery telemetry and more than 50% before dispatch. Stop dispatch on stale telemetry, transport change, failed guard, missed acknowledgement, unexpected output or loss of supervision. At or below 30% request shutdown and verify power-off. A software watchdog is not a recovery guarantee.

Accept only a complete 60-slot ledger with unique ordered receipts tied to the frozen identities, exact expected outputs, valid guards, no faults, and confirmed cleanup. Verify stop, release and restoration, stock digital idle, agent running, radio re-enumeration, unchanged installation and removal of staged files. A failed or partial attempt earns **zero** cases. Preserve its evidence. Uncertain recovery locks further dispatch until independent recovery and, when required, a verified fresh boot. Never automatically retry a failed operation.

## 8. Adjudicate, iterate and close

- **No model fits.** Check fixture integrity, ordering, readback and mode assumptions first. Retain the failed observation as a counterexample. Revise only the disputed field or formula. Repeat the exact images and inputs under a new reviewed identity before expanding.
- **Several fit.** Store every survivor. Choose a new discriminating vector or observation channel. Mark the measured projection as sampled. Repeating an indistinguishable input adds no semantic distinction.
- **One fits.** Run an independent held-out contrast and repeat after a separate setup before promoting the tested effect. Record unsupported modes, alias classes, flags and timing independently. A finite panel cannot prove universal equivalence.
- **A rule changes.** Find every dependent encoding, packet and downstream receiver model. Invalidate affected claims, retain old evidence, rerun held-out and regression tests, then update the decoder, simulator and instruction reference following [contribution guidance](../../CONTRIBUTING.md).

At each iteration reconcile all forms, packet variants, occurrence keys and prefix owners. Publish separate counts for classified families, exact encodings, hardware samples, discriminated effects, observed contexts, tied models, blocked items, interrupted attempts and recovered sessions. A site is never an extra trial.

**Classification closes** when each occurrence has a reviewed role or an explicit unresolved question, each bit has a known interpretation or documented uncertainty, every prefix has an owner or open exception, and all counts reconcile. This is inventory coverage. **Semantic completion** requires resolving those exceptions. **Hardware closure** requires a linked, accepted measurement and independent contrast for each claimed effect of each exact eligible encoding, plus original-context evidence for each claimed packet behavior. Report unavailable or unsafe forms separately. Never call a blocked item validated.

## First work orders

1. Revisit the 101 tied panels. Test which uncertainties require a different immediate, width or readout. Do not repeat the same input to establish signedness.
2. In parallel offline, calibrate predicate readout for 37 compact forms and compare the 55 B3C0 candidates with neighboring arithmetic forms. Hold out whole loops. B3C0 has no automatic right to the B3C8 interpretation.
3. Review named register-only operations for exact round trips. Investigate the 26 distinct parallel packets whose normalized members all have isolated samples. They provide starting controls, not packet validation.
4. Resolve special-register and stride risks, memory bounds and owner prefixes before widening the fixture. Keep stack, system, loader and control work on the context route. Re-rank after each accepted or contradicted batch.
