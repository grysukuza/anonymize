"""Pattern recognizers for HIPAA Safe Harbor identifiers Presidio lacks.

Stock Presidio covers phone, email, SSN, URL and IP well, and leans on spaCy
for names, places and dates. That leaves most of the Safe Harbor list
(45 CFR 164.514(b)(2)) undetected: ZIP codes, ages over 89, health plan and
device identifiers, vehicle identifiers, facility names and street addresses.
Each entry below is one of those categories.

How the patterns are written:

- Presidio compiles every pattern case-insensitively with the ``regex``
  module, so ``(?-i:...)`` marks the parts where capitalisation is the signal
  (names, facilities, state codes).
- ``LABEL ... \\K VALUE`` matches the label and then reports only the value,
  so "Member ID:" stays readable in the output.
- Every pattern must run in time linear in the text. A token is matched with
  a bounded repeat (``{0,38}``, never ``*``), so a long run of name-like or
  code-like characters ("Aa-Aa-Aa-...") costs a fixed amount per position
  and not the length of the run. Whitespace after a label is possessive
  (``\\s*+``), and lookbehinds are bounded. Presidio drops a pattern that
  runs past its timeout and carries on without it, so a slow pattern is a
  missed identifier as well as a stalled request.
"""

from __future__ import annotations

from collections.abc import Iterator
from itertools import chain, pairwise
import re

from presidio_analyzer import Pattern, PatternRecognizer, RecognizerResult

# Optional separator between a label and its value: "ID: 7", "ID # 7", "ID is 7".
_SEP = r"\s*+(?:(?:[:#=]|is\b)\s*+)?"
_DESIGNATOR = r"(?:id|no\.?|number|num|#|code)"
# A token that looks like an identifier: starts alphanumeric, has a digit.
# Further groups of four or more digits after a space belong to it ("4471 55018").
_ID = r"(?=[A-Z0-9-]{0,29}\d)[A-Z0-9][A-Z0-9-]{3,29}\b(?: \d{4,12}\b){0,3}"
# The short "Serial" label also appears in clinical prose. Require a full
# code shape, so a finding such as "Serial: 12-lead ECGs" is kept.
_DEVICE_SERIAL = (
    r"(?:(?=[A-Z0-9-]{0,29}[A-Z])(?=(?:[A-Z-]{0,29}[0-9]){3})"
    r"[A-Z0-9][A-Z0-9-]{4,28}[A-Z0-9]|[0-9]{6,30})"
)
_SERIAL_CELL = re.compile(_DEVICE_SERIAL, re.IGNORECASE | re.ASCII)
_PIPE_OR_ESCAPE = re.compile(r"\\.|\|")
_MARKDOWN_DIVIDER = re.compile(r":?-+:?")

# Name tokens. All case-sensitive, so wrap uses in (?-i:...).
_NAME = r"\p{Lu}[\p{L}'’-]{0,38}\p{Ll}"  # LaShawn, DeVries, O'Brien, Quintrell-Abernathy, Kraków
_UPPER_NAME = r"\p{Lu}[\p{Lu}'’-]{1,39}"  # HALVORSEN
_ANY_NAME = rf"(?:{_NAME}|{_UPPER_NAME})"
_INITIAL = r"\p{Lu}\.?(?![\p{L}])"  # a middle initial, never the first letter of a word
_CREDENTIAL = r"(?:MD|DO|RN|NP|PA-C|PhD|DDS|DMD|PharmD|LCSW|CRNA|FNP|APRN)"
# Capitalised words that are clinical, not a person: "Chest Pain", "Atrial
# Flutter" and "MOTHER - BREAST CANCER" must not be taken for names.
_NOT_A_NAME = (
    "pain|failure|disease|syndrome|injury|infection|fibrillation|flutter|pneumonia|rhythm|fracture|cancer|"
    "carcinoma|diabetes|diabetic|hypertension|mellitus|disorder|deficiency|insufficiency|stenosis|effusion|"
    "embolism|arrest|sepsis|bleeding|anemia|lesion|tumor|ulcer|obstruction|edema|infarction|ischemia|stroke|"
    "seizure|headache|cough|fever|nausea|vomiting|dyspnea|abscess|cellulitis|asthma|depression|anxiety|"
    "history|examination|exam|assessment|medications|allergies|diagnosis|summary|report|results|status|"
    "complaint|acute|chronic|bilateral|normal|abnormal|negative|positive|left|right|upper|lower|mild|moderate|"
    "severe|type|stage|grade|unspecified|essential|benign|malignant|primary|secondary|congestive|atrial|"
    "ventricular|cardiac|pulmonary|renal|hepatic|urinary|respiratory|total|partial|knee|hip|shoulder|breast|"
    "colon|lung|liver|kidney|heart|blood|chest|replacement|repair|removal|biopsy|surgery|procedure|therapy|"
    "treatment|care|plan|review|systems|signs|physical|medical|surgical|illness|pressure|glucose|test|labs?|"
    "imaging|scan|ultrasound|diet|discharge|admission|instructions|health|outpatient|inpatient|emergency|"
    "department|nursing|skilled|code|known|applicable|none|unknown|pay|insurance|medicare|medicaid|"
    "denies|reports|complains|presents|states|no|not|with|without"
)
# Endings that mark a clinical word: Ketoacidosis, Arthroplasty, Tachycardia.
_NOT_A_NAME_ENDING = (
    r"\p{L}{3,}(?:itis|osis|a?emia|pathy|ectomy|plasty|otomy|ostomy|oscopy|ography|ogram|algia|uria|pnea|megaly|"
    r"rrhea|rrhage|penia|plegia|paresis|cardia|trophy|plasia|ation|ectasis|lysis)|\p{L}{4,}omas?"
)
_CLINICAL_WORD = rf"(?i:(?:{_NOT_A_NAME})\b|(?:{_NOT_A_NAME_ENDING})\b)"
# A name part that is not a clinical word.
_PERSON_PART = rf"(?!{_CLINICAL_WORD}){_ANY_NAME}"
_MIXED_PERSON_PART = rf"(?!{_CLINICAL_WORD}){_NAME}"

_STATES = (
    "Alabama|Alaska|Arizona|Arkansas|California|Colorado|Connecticut|Delaware|Florida|Georgia|"
    "Hawaii|Idaho|Illinois|Indiana|Iowa|Kansas|Kentucky|Louisiana|Maine|Maryland|Massachusetts|"
    "Michigan|Minnesota|Mississippi|Missouri|Montana|Nebraska|Nevada|New Hampshire|New Jersey|"
    "New Mexico|New York|North Carolina|North Dakota|Ohio|Oklahoma|Oregon|Pennsylvania|"
    "Rhode Island|South Carolina|South Dakota|Tennessee|Texas|Utah|Vermont|Virginia|Washington|"
    "West Virginia|Wisconsin|Wyoming"
)
# State codes that are not also clinical abbreviations. The rest (MI, CA, CT,
# MD, PA, OR, MS, LA, NC, SC, TX, ...) only count as a state before a ZIP code.
_PLAIN_STATE_CODES = "AK|AZ|FL|IA|IL|KY|MN|MT|NH|NJ|NM|NV|NY|OH|RI|TN|UT|WA|WI|WV|WY"
_ANY_STATE_CODE = (
    _PLAIN_STATE_CODES + "|AL|AR|CA|CO|CT|DC|DE|GA|HI|ID|IN|KS|LA|MA|MD|ME|MI|MO|MS|NC|ND|NE|OK|OR|PA|SC|SD|TX|VA|VT"
)
_ZIP = r"\d{5}(?:-\d{4})?"
_CITY = rf"{_ANY_NAME}(?: {_ANY_NAME}){{0,2}}"
# A number right before one of these is a dose or a measurement: "SC 40000
# units" is not a ZIP code and "5000 UNITS SQ" is not a street address.
_NOT_A_MEASURE = r"(?!\s{0,2}(?:mg|mcg|ml|units?|iu|meq|mmol|cc|mm|cm|kg|lbs?|bpm|ms|msec|hz|%)(?![A-Za-z]))"

_STREET_WORDS = (
    "street|avenue|ave|road|lane|drive|boulevard|blvd|court|way|place|terrace|circle|highway|hwy|"
    "parkway|pkwy|trail|square"
)
# Abbreviations that are also clinical shorthand (SQ, LN, CT, DR, ST, PL).
_STREET_ABBREVIATIONS = "St|Rd|Ln|Dr|Ct|Pl|Ter|Cir|Trl|Sq"
_UNIT = r"(?:\.?,?[ \t]{0,4}(?:apt|apartment|suite|ste|unit|#)[ \t]{0,4}\.?[ \t]{0,4}[A-Z0-9-]{1,12})"
_UNIT_SUFFIX = _UNIT + "?"

_FACILITY_TYPES = (
    "Hospital|Clinic|Medical Center|Medical Centre|Health Center|Health System|Healthcare|Infirmary|"
    "Nursing Home|Nursing Facility|Hospice|Rehabilitation Center|Rehab Center|Urgent Care|Surgery Center|"
    "Cancer Center|Eye Center|Institute|Family Practice|Medical Group|Medical Associates|Dialysis Center|"
    "Memorial|Sanatorium"
)
_FACILITY_TOKEN = r"(?:St\.|Mt\.|Ft\.|[A-Z][A-Za-z'&-]{0,30})"  # noqa: S105  (a word of a name, not a secret)
_SPECIALTIES = (
    "Pediatrics|Cardiology|Orthopedics|Orthopaedics|Dermatology|Neurology|Oncology|Urology|"
    "Gastroenterology|Nephrology|Pulmonology|Endocrinology|Rheumatology|Ophthalmology|Podiatry|Psychiatry|"
    "Radiology|Dental|Dentistry|Pharmacy|Physical Therapy|Internal Medicine|Family Medicine|Primary Care|"
    "Obstetrics|Gynecology|Womens Health|Women's Health|Pain Management|Sports Medicine|Home Health|"
    "Behavioral Health"
)
# Words that start a sentence or a kind of care, not a facility's own name:
# "Discharge to Skilled Nursing Facility" names no one.
_NOT_A_FACILITY_START = (
    "the|a|an|this|that|our|your|his|her|their|at|in|to|from|of|and|or|with|for|per|no|see|seen|during|"
    "after|before|brief|outside|local|prior|previous|another|same|admitted|transferred|discharged|referred|"
    "skilled|nursing|outpatient|inpatient|acute|subacute|urgent|emergency|primary|family|internal|physical|"
    "occupational|home|behavioral|mental|sports|pain"
)
# "Hospital course", "Clinic visit": the type word is not ending a name.
_NOT_A_FACILITY_END = "course|stay|day|days|admission|discharge|visit|note|notes|bed|staff|policy|records?|chart|team"
# "Referred to Interventional Radiology" is a service, not a named practice.
_NOT_A_PRACTICE_START = (
    "interventional|diagnostic|nuclear|pediatric|adult|general|outpatient|inpatient|vascular|medical|surgical|"
    "radiation|clinical|geriatric|neonatal|maternal|fetal|reproductive|cardiothoracic|orthopedic|plastic|"
    "trauma|transplant|emergency|critical|intensive|palliative|hospice|physical|occupational|speech|"
    "respiratory|infectious|preventive|integrative|addiction|child|adolescent|the|our|your|his|her|their"
)

_HOLIDAYS = (
    r"Thanksgiving|Christmas(?:\s{1,3}(?:Eve|Day))?|Xmas|Easter(?!\s{1,3}egg)|Halloween|"
    r"New\s{1,3}Year'?s(?:\s{1,3}(?:Eve|Day))?|Labor\s{1,3}Day|Memorial\s{1,3}Day|Independence\s{1,3}Day|"
    r"Fourth\s{1,3}of\s{1,3}July|Valentine'?s\s{1,3}Day|MLK\s{1,3}Day|Veterans\s{1,3}Day|"
    r"Presidents'?\s{1,3}Day|Mother'?s\s{1,3}Day|Father'?s\s{1,3}Day|Hanukkah|Yom\s{1,3}Kippur|"
    r"Rosh\s{1,3}Hashanah|Ramadan|Eid|Diwali|Passover|Good\s{1,3}Friday"
)
# Whole month names and their abbreviations only: "decreased" is not December.
_MONTH = (
    r"(?:JAN(?:UARY)?|FEB(?:RUARY)?|MAR(?:CH)?|APR(?:IL)?|MAY|JUNE?|JULY?|AUG(?:UST)?|SEPT?(?:EMBER)?|"
    r"OCT(?:OBER)?|NOV(?:EMBER)?|DEC(?:EMBER)?)\.?"
)
_MM = r"(?:0?[1-9]|1[0-2])"
_DD = r"(?:0?[1-9]|[12]\d|3[01])"
# Two small numbers around a slash are a date only when nothing says they are
# a reading. A ratio right after one of these labels is a score ("pain 8/10"),
# one right before one of these words is a grade or a strength ("2/6 systolic
# murmur", "500/125 mg"), and a half or a quarter of something is a fraction
# ("D5 1/2 NS", "1/2 cup"). "On 4/9 NS 1 L bolus" is still a date.
_RATIO_LABEL = (
    r"(?:pain|motor|strength|power|dtrs?|reflex|reflexes|pulses?|gcs|apgars?|murmur|grade|score|scale|bp|"
    r"d5|d10|dextrose)"
)
_SLASHED = r"\d{1,2}/\d{1,4}"
_NOT_A_FRACTION = (
    r"(?!(?:1/2|1/3|1/4|2/3|3/4)\s{0,2}(?:ns|normal\s{1,3}saline|cup|dose|inch|hour|hr|of\s{1,3}(?:a|the)|ppd|"
    r"tsp|tbsp|teaspoon|tablespoon|strength|pill|can|glass|pack|block|mile)\b)"
)
_NOT_A_RATIO = (
    rf"(?<!\b{_RATIO_LABEL}\s{{0,2}}:?\s{{0,2}}{_SLASHED})"
    r"(?!\s{0,2}(?:mg|mcg|g|ml|l|units?|iu|meq|mmol|tabs?|tablets?|caps?|capsules?|bottles?|sets?|cc|mm|cm|%|"
    r"systolic|diastolic|holosystolic|pansystolic|ejection|sem|murmur|strength|power|pulses?|reflex|reflexes|"
    r"dtrs?|pitting|edema|throughout|bilaterally)\b)"
)
# "2/2" is shorthand for "secondary to" far more often than it is February
# 2nd, so it counts as a date only after a word that introduces one.
_DATE_INTRODUCER = (
    r"(?:on|dob|date|dated|since|until|from|by|seen|admitted|discharged|born|scheduled|appt|due|before|after)"
)

_AGE = r"(?:9\d|1[0-4]\d)"
_ID_NOUNS = (
    "subject|study|sample|specimen|accession|encounter|visit|case|order|account|acct|record|"
    "registration|badge|employee|patient|chart|claim|invoice|confirmation|tracking|reference|ref|"
    r"participant|requisition|req\.?|hosp\.?|hospital|rx|prescription"
)
# Nouns that name an identifier even with no "number" or "#" after them.
_BARE_ID_NOUNS = (
    r"accession|encounter|invoice|claim|chart|account|acct|badge|confirmation|tracking|reference|ref|"
    r"participant|subject|specimen|requisition|req"
)
# Words that follow "@" in a note without being anyone's handle.
_NOT_A_HANDLE = (
    "rest|home|night|bedtime|work|school|baseline|discharge|admission|time|the|this|that|his|her|their|least|"
    "most|max|min|goal|rate|risk|all|any|each|every|approx|about|around|room|bed|level|site|onset|peak|trough|"
    "noon|midnight|hs|qhs|bid|tid|qid|prn"
)
_ORGANISMS = (
    "coli|difficile|diff|aureus|pylori|pneumoniae|faecalis|faecium|albicans|influenzae|pyogenes|aeruginosa|"
    "tuberculosis|epidermidis|cloacae|mirabilis|vaginalis|trachomatis"
)
# A table cell: bounded by a pipe or tab on one side and a pipe, tab or line
# end on the other.
_CELL_START = r"(?:(?<=[|\t][ ]{0,3})|(?<=^[ ]{0,3})(?=[^|\t\n]{1,60}[|\t]))"
_CELL_END = r"(?=[ ]{0,40}(?:[|\t]|$))"  # fixed-width tables pad their cells
_FILE_TYPES = "png|jpe?g|gif|tiff?|bmp|heic|heif|dcm|dicom|pdf"

# (entity, pattern name, regex, score). Order within an entity does not matter.
SAFE_HARBOR_PATTERNS: tuple[tuple[str, str, str, float], ...] = (
    # --- (A) Names spaCy misses for lack of sentence context.
    (
        "PERSON",
        "name_only_input",
        rf"\A(?=.{{0,120}}\Z)\s*+(?!.{{0,120}}?{_CLINICAL_WORD})"
        rf"(?-i:{_NAME}(?: {_INITIAL})?(?: {_NAME}){{1,2}})\s*\Z",
        0.5,
    ),
    (
        "PERSON",
        "name_only_input_last_first",
        rf"\A(?=.{{0,120}}\Z)\s*+(?-i:{_MIXED_PERSON_PART}, {_MIXED_PERSON_PART}(?: {_INITIAL})?)\s*\Z",
        0.5,
    ),
    # "Name: Smith" and "Last Name: Oyelowo": a name field may hold one word.
    # "Drug Name: Metformin" is not a person's name field.
    (
        "PERSON",
        "name_field",
        r"\bname(?<!\b(?:drug|generic|brand|trade|product|medication|med|test|procedure|study|protocol|device|"
        r"allergen|diagnosis|problem|plan)\s{1,2}name)\s*+[:=]\s*+\K"
        rf"(?-i:{_ANY_NAME}(?:(?:, ?| )(?:{_INITIAL}|{_ANY_NAME})){{0,3}})",
        0.6,
    ),
    # After a role, require two name parts: "Patient: No chest pain" is not a name.
    (
        "PERSON",
        "name_after_role",
        r"\b(?:patient|pt|client|resident|mother|father|spouse|wife|husband|daughter|son|guardian|contact"
        r"|physician|provider|doctor|attending|surgeon|nurse|pcp|referring)\s*+[:=-]\s*+\K"
        rf"(?-i:{_PERSON_PART}(?:, ?| )(?:{_INITIAL} )?{_PERSON_PART}(?: {_INITIAL})?)",
        0.6,
    ),
    ("PERSON", "name_after_title", rf"(?-i:\b(?:Dr|Mr|Mrs|Ms|Miss|Prof)\.? )\K(?-i:{_NAME}(?: {_NAME})?)", 0.6),
    ("PERSON", "upper_name_after_title", rf"(?-i:\b(?:DR|MR|MRS|MS)\. )\K(?-i:{_UPPER_NAME})", 0.6),
    # "Hold Coumadin, DO NOT restart" has no osteopath in it.
    (
        "PERSON",
        "name_before_credential",
        rf"(?-i:\b{_MIXED_PERSON_PART}(?: {_INITIAL})? {_MIXED_PERSON_PART}"
        rf"(?=,? {_CREDENTIAL}\b(?!\s{{1,3}}(?i:not)\b)))",
        0.6,
    ),
    # Names standing alone in a table cell.
    (
        "PERSON",
        "cell_last_first",
        rf"{_CELL_START}(?-i:{_MIXED_PERSON_PART}, {_MIXED_PERSON_PART}(?: {_INITIAL})?){_CELL_END}",
        0.5,
    ),
    (
        "PERSON",
        "cell_initial_surname",
        rf"{_CELL_START}(?-i:\p{{Lu}}\. ?(?!(?i:{_ORGANISMS})\b){_MIXED_PERSON_PART}){_CELL_END}",
        0.5,
    ),
    # --- (B) Geographic subdivisions smaller than a state.
    (
        "LOCATION",
        "street_address",
        rf"\b\d{{1,6}}{_NOT_A_MEASURE}[ \t]++(?-i:(?:[NSEW]\.?[ \t]++)?(?:[A-Z][A-Za-z'.-]{{0,30}}[ \t]++){{1,4}})"
        rf"(?:(?:{_STREET_WORDS})\b|(?-i:(?:{_STREET_ABBREVIATIONS})\b)){_UNIT_SUFFIX}",
        0.75,
    ),
    # An all-caps abbreviation (ST, LN, SQ) only ends an address before
    # punctuation or a line end, and only after a real word: "10 U SQ now"
    # is a dose and "12 AXILLARY LN POSITIVE" is a lymph node count.
    (
        "LOCATION",
        "street_address_upper",
        rf"\b\d{{1,6}}{_NOT_A_MEASURE}[ \t]++"
        r"(?-i:(?:[NSEW][ \t]++)?(?:[A-Z]{1,30}[ \t]++){0,3}[A-Z]{3,30}[ \t]++(?:[A-Z]{1,30}[ \t]++){0,2}"
        r"(?:ST|RD|LN|DR|CT|PL|TER|CIR|TRL|SQ|AVE|BLVD|HWY|PKWY)\b)"
        rf"(?:{_UNIT}|(?=\.?[ \t]{{0,4}}(?:,|;|$)))",
        0.7,
    ),
    # Dictated or typed without capitals: "lives at 22 quarry street".
    (
        "LOCATION",
        "street_address_lower",
        r"\b\d{1,6}[ \t]++(?:[a-z]{2,20}[ \t]++){1,3}(?:street|avenue|boulevard)\b",
        0.6,
    ),
    (
        "LOCATION",
        "address_field",
        r"\b(?:address|addr|street)\s*+[:=]?\s*+\K\d{1,6}(?:[ \t]{1,8}(?-i:[A-Z0-9#][\w'.#-]{0,30})){1,7}",
        0.75,
    ),
    ("LOCATION", "po_box", r"\bP\.?\s?O\.?\s*+Box\s++\d{1,10}\b", 0.8),
    ("LOCATION", "city_field", rf"\bcity\s*+[:=]\s*+\K(?-i:{_NAME}(?: {_NAME}){{0,2}})", 0.6),
    ("LOCATION", "county", rf"(?-i:\b{_NAME}(?: {_NAME})? County\b)", 0.6),
    (
        "LOCATION",
        "city_state",
        rf"\b(?-i:{_NAME}(?: {_NAME}){{0,2}}),\s?(?:(?:{_STATES})\b|(?-i:{_PLAIN_STATE_CODES})\b)",
        0.6,
    ),
    # With a ZIP code after it, any state code counts, comma or not.
    (
        "LOCATION",
        "city_state_zip",
        rf"\b(?-i:{_CITY}),?[ \t](?-i:{_ANY_STATE_CODE})(?=[ \t,]{{1,3}}\d{{5}}\b{_NOT_A_MEASURE})",
        0.6,
    ),
    ("ZIP_CODE", "zip_plus_four", r"\b\d{5}-\d{4}\b", 0.6),
    ("ZIP_CODE", "zip_field", rf"\b(?:zip|postal)(?:\s{{0,3}}code)?{_SEP}\K{_ZIP}\b", 0.85),
    (
        "ZIP_CODE",
        "zip_after_state_code",
        rf"(?<=\b(?-i:{_ANY_STATE_CODE})[ \t,]{{1,3}}){_ZIP}\b{_NOT_A_MEASURE}",
        0.7,
    ),
    ("ZIP_CODE", "zip_after_state_name", rf"\b(?:{_STATES})\s++\K{_ZIP}\b", 0.7),
    # --- (C) Dates neither Presidio nor spaCy flags reliably, and ages over 89.
    (
        "DATE_TIME",
        "month_day",
        rf"(?<![\w/])(?<!\d\.)(?!2/2\b){_NOT_A_FRACTION}{_MM}/{_DD}(?![\d/]|\.\d){_NOT_A_RATIO}",
        0.4,
    ),
    ("DATE_TIME", "second_of_february", rf"\b{_DATE_INTRODUCER}[\s:]{{1,3}}\K2/2(?![\d/]|\.\d)", 0.4),
    (
        "DATE_TIME",
        "month_year",
        rf"(?<![\w/])(?<!\d\.)(?!2/2\b){_NOT_A_FRACTION}{_MM}/(?:(?:19|20)\d{{2}}|\d{{2}})(?![\d/]|\.\d){_NOT_A_RATIO}",
        0.4,
    ),
    ("DATE_TIME", "dotted_date", rf"\b{_MM}\.{_DD}\.(?:\d{{4}}|\d{{2}})\b", 0.6),
    ("DATE_TIME", "day_month_name_year", rf"\b\d{{1,2}}[- ]?{_MONTH}[- ]?(?:\d{{4}}|\d{{2}})\b", 0.6),
    ("DATE_TIME", "spaced_date", rf"\b{_MM} {_DD} (?:19|20)\d{{2}}\b|\b(?:19|20)\d{{2}} {_MM} {_DD}\b", 0.5),
    ("DATE_TIME", "holiday", rf"\b(?:{_HOLIDAYS})\b", 0.5),
    ("AGE", "age_number_then_unit", rf"\b{_AGE}\+?(?=[-\s]{{0,3}}(?:years?|yrs?|y/?o[mf]?|y\.o\.?)\b)", 0.85),
    (
        "AGE",
        "age_field",
        rf"\bage[ds]?(?:\s{{1,3}}at\s{{1,3}}[a-z]{{1,20}})?\s*+(?:of\s++)?(?:[:=]\s*+)?\K{_AGE}(?=y?\b)",
        0.85,
    ),
    ("AGE", "age_and_a_half", rf"\b{_AGE}(?=\s{{1,3}}and\s{{1,3}}a\s{{1,3}}half\s{{1,3}}years?\b)", 0.85),
    ("AGE", "age_turned", rf"\bturned\s++\K{_AGE}\b", 0.85),
    # --- (D) Phone numbers written without an area code, and extensions.
    # "500-1000 mg" is a dose range and "extension 10 degrees" a joint angle.
    ("PHONE_NUMBER", "seven_digit_phone", rf"(?<![\d-])\d{{3}}[-.]\d{{4}}(?![\d-]){_NOT_A_MEASURE}", 0.4),
    (
        "PHONE_NUMBER",
        "extension",
        r"\b(?:ext\.?\s*+\K\d{2,6}|extension\s*+\K\d{3,6})\b(?!\s{0,2}(?:degrees?|deg|°))",
        0.5,
    ),
    # --- (F) Presidio only accepts an email or URL whose domain ends in a
    # public suffix, so internal or reserved domains went undetected.
    (
        "EMAIL_ADDRESS",
        "email_any_domain",
        r"\b[A-Z0-9._%+-]{1,64}@[A-Z0-9-]{1,63}(?:\.[A-Z0-9-]{1,63}){1,8}\b",
        0.9,
    ),
    (
        "EMAIL_ADDRESS",
        "email_spelled_out",
        r"\b[a-z0-9_]{1,30}(?: (?:dot|underscore|dash) [a-z0-9_]{1,30}){0,4} at [a-z0-9-]{1,30}"
        r"(?: dot [a-z0-9-]{1,30}){0,3} dot (?:com|org|net|edu|gov|mil|io|us|uk|ca|co)\b",
        0.7,
    ),
    ("URL", "www_any_domain", r"\bwww\.[A-Z0-9-]{1,63}(?:\.[A-Z0-9-]{1,63}){1,8}(?:/\S{0,2000})?", 0.6),
    ("URL", "url_with_scheme", r"\b(?:https?|s?ftp|file)://[^\s<>\"']{1,2000}(?<![.,;:!?)\]])", 0.6),
    # --- (G) The last four digits of an SSN.
    (
        "US_SSN",
        "ssn_last_four",
        r"\b(?:SSN|social\s{1,3}security(?:\s{1,3}(?:number|no\.?|#))?)\s*+(?:[:#]\s*+)?\K\d{4}\b",
        0.6,
    ),
    # --- (H) Medical record numbers. The label is part of the span.
    # The first pattern is the original one, kept as it was: it also covers
    # layouts the stricter pattern below does not.
    ("MEDICAL_RECORD_NUMBER", "mrn_original", r"\b(?:MRN|Medical Record Number)[:#\s-]*[A-Z0-9]{6,12}\b", 0.9),
    (
        "MEDICAL_RECORD_NUMBER",
        "mrn",
        r"\b(?:MRN(?![A-Za-z])|MR\s?#|medical\s{1,3}record(?:\s{1,3}(?:number|no\.?|#))?"
        r"|chart\s{1,3}(?:number|no\.?|#))"
        r"\s*+(?:(?:[:#-]|is\b)\s*+){0,2}(?=[A-Z0-9-]{0,14}\d)[A-Z0-9][A-Z0-9-]{2,14}\b",
        0.9,
    ),
    # --- (I) Health plan beneficiary numbers.
    (
        "HEALTH_PLAN_ID",
        "plan_id_field",
        rf"\b(?:member|subscriber|policy|beneficiary|group|plan|insurance|medicaid|medicare)"
        rf"\s*+{_DESIGNATOR}{_SEP}\K{_ID}",
        0.85,
    ),
    ("HEALTH_PLAN_ID", "medicare_claim_number", rf"\b(?:HICN|HIC\s?#|MBI)(?![A-Za-z]){_SEP}\K{_ID}", 0.85),
    (
        "HEALTH_PLAN_ID",
        "medicare_mbi",
        r"\b[1-9][AC-HJKMNP-RT-Y][AC-HJKMNP-RT-Y0-9]\d-?[AC-HJKMNP-RT-Y][AC-HJKMNP-RT-Y0-9]\d-?"
        r"[AC-HJKMNP-RT-Y]{2}\d{2}\b",
        0.7,
    ),
    # --- (K) Certificate and licence numbers. "DL" is a driver's licence
    # only in capitals and on its own: "mg/dL 0-149" is a lab range.
    (
        "LICENSE_NUMBER",
        "licence_field",
        r"(?:\b(?:CLIA|NPI|DEA|UPIN|licen[sc]e|lic\.|certificate|cert)|(?<![/\w])(?-i:DL))(?![A-Za-z])"
        rf"(?:\s*+{_DESIGNATOR})?{_SEP}\K{_ID}",
        0.7,
    ),
    # --- (L) Vehicle identifiers.
    ("VEHICLE_ID", "vin", r"\b(?=[A-Z0-9]{0,16}\d)(?=[A-Z0-9]{0,16}[A-Z])[A-HJ-NPR-Z0-9]{17}\b", 0.7),
    (
        "VEHICLE_ID",
        "plate_field",
        r"\b(?:(?:licen[sc]e\s++)?plate(?:\s++(?:number|no\.?|#))?|tag\s*+(?:number|no\.?|#)"
        rf"|(?:vehicle|car|truck|auto)\s++tag){_SEP}\K"
        r"(?:(?-i:[A-Z]{2,3})[ -])?(?=[A-Z0-9-]{0,7}\d)[A-Z0-9][A-Z0-9-]{2,7}\b",
        0.8,
    ),
    # --- (M) Device identifiers and serial numbers.
    (
        "DEVICE_ID",
        "serial_field",
        rf"\b(?:serial\s*+(?:number|no\.?|#)|s/n|(?:device|implant)\s++{_DESIGNATOR}|udi|imei)(?![A-Za-z]){_SEP}\K{_ID}",
        0.8,
    ),
    ("DEVICE_ID", "serial_colon", rf"\bserial[ \t]*+:[ \t]*+\K{_DEVICE_SERIAL}(?![\w-]|[./]\w)", 0.8),
    ("DEVICE_ID", "sn_field", rf"\bSN\s*+[:#]\s*+\K{_ID}", 0.8),
    # A bare "serial" is also an adjective ("serial 12-lead ECGs"), and a bare
    # "sn" is tin, so the value must look like a serial: six or more
    # characters, four of them digits.
    (
        "DEVICE_ID",
        "serial_bare",
        r"\bserial\s++\K(?=(?:[A-Z-]{0,29}\d){4})(?-i:[A-Z0-9][A-Z0-9-]{5,29})\b",
        0.8,
    ),
    ("DEVICE_ID", "sn_bare", r"\bsn\s++\K(?=(?:[A-Z-]{0,29}\d){4})[A-Z0-9][A-Z0-9-]{5,29}\b", 0.6),
    # A GS1 device identifier: "(01)" and a 14-digit item number, then
    # further bracketed fields (expiry, lot, serial).
    ("DEVICE_ID", "udi_gs1", r"\(01\)\d{14}(?:\(\d{2,4}\)[A-Z0-9]{1,20}){0,6}", 0.8),
    # --- (P, R) Biometric references and any other unique code.
    # A bare "ID:" also heads the infectious disease section, so its value
    # needs three digits: "ID: COVID-19 pneumonia" is not an identifier.
    (
        "UNIQUE_ID",
        "id_field",
        rf"\b(?:id|identifier)\b(?:\s*+(?:number|no\.?|#))?{_SEP}\K(?=(?:[A-Z-]{{0,29}}\d){{3}}){_ID}",
        0.6,
    ),
    ("UNIQUE_ID", "noun_number", rf"\b(?:{_ID_NOUNS})\s*+{_DESIGNATOR}{_SEP}\K{_ID}", 0.6),
    # "(ref 70-100)" is a reference range, not a reference number.
    (
        "UNIQUE_ID",
        "noun_then_code",
        rf"\b(?:{_BARE_ID_NOUNS})\b\.?{_SEP}\K(?!\d{{1,3}}-\d{{1,3}}\b)"
        r"(?=[A-Z0-9-]{0,29}\d)[A-Z0-9][A-Z0-9-]{4,29}\b",
        0.6,
    ),
    (
        "UNIQUE_ID",
        "social_handle",
        rf"(?<![\w.@])@(?!(?:{_NOT_A_HANDLE})\b)(?-i:[A-Za-z][A-Za-z0-9_]{{2,29}})\b",
        0.6,
    ),
    # Codes that are identifiers by their shape alone, label or not: a few
    # letters and six or more digits (but not a genetic variant, "rs429358"),
    # a lettered prefix before five or more digits, an employer's tax number,
    # and a hash of 32 or more hex digits.
    ("UNIQUE_ID", "letters_then_digits", r"\b(?!rs\d)[A-Z]{1,5}\d{6,14}[A-Z]?\b", 0.5),
    ("UNIQUE_ID", "prefix_dash_digits", r"\b[A-Z]{2,8}-\d{5,14}\b", 0.5),
    ("UNIQUE_ID", "employer_tax_number", r"\b\d{2}-\d{7}\b", 0.5),
    ("UNIQUE_ID", "hex_digest", r"\b[0-9A-F]{32,128}\b", 0.5),
    # --- (Q) Photographs: an image or scan is referred to by its file name,
    # which usually carries the patient's name or a record number.
    (
        "UNIQUE_ID",
        "image_file_name",
        rf"\b[\w-]{{1,64}}(?:\.[\w-]{{1,32}}){{0,3}}\.(?:{_FILE_TYPES})\b",
        0.6,
    ),
    # --- Facility names: capitalised words ending in a facility type.
    (
        "HOSPITAL",
        "facility_name",
        rf"\b(?!(?:{_NOT_A_FACILITY_START})\s)(?-i:(?:{_FACILITY_TOKEN}\s){{1,5}}"
        rf"(?:{_FACILITY_TYPES}|{_FACILITY_TYPES.upper()}))\b(?!\s{{1,3}}(?:{_NOT_A_FACILITY_END})\b)",
        0.7,
    ),
    # A named practice: "seen at Ashgrove Pediatrics". The preposition keeps
    # "Consulted Cardiology" and "Pediatrics was called" out.
    (
        "HOSPITAL",
        "named_practice",
        rf"\b(?:at|from|to|with|by)\s++\K(?!(?:{_NOT_A_PRACTICE_START})\b)"
        rf"(?-i:{_NAME}(?: {_NAME}){{0,2}} (?:{_SPECIALTIES}))\b",
        0.6,
    ),
    (
        "HOSPITAL",
        "known_facility",
        r"\b(?:General Hospital|St\. Mary's Hospital|City Clinic|Northwestern Memorial Hospital"
        r"|University of Chicago)\b",
        0.85,
    ),
)


def _pipe_rows(text: str) -> Iterator[list[tuple[int, str]]]:
    """Yield each line's pipe-bounded cells and their offsets in the note."""
    offset = 0
    for line in text.splitlines(keepends=True):
        pipes = [match.start() for match in _PIPE_OR_ESCAPE.finditer(line) if match[0] == "|"]
        cells = []
        if pipes and pipes[0] == len(line) - len(line.lstrip()) and pipes[-1] == len(line.rstrip()) - 1:
            for start, end in pairwise(pipes):
                cell = line[start + 1 : end]
                cells.append((offset + end - len(cell.lstrip()), cell.strip()))
        yield cells
        offset += len(line)


def _serial_cells(text: str) -> Iterator[tuple[int, str]]:
    serial_columns = ()
    column_count = 0
    for row, following in pairwise(chain(_pipe_rows(text), ([],))):
        labels = tuple(index for index, (_, cell) in enumerate(row) if cell.casefold() == "serial")
        if labels == (0,) and len(row) == 2 and _SERIAL_CELL.fullmatch(row[1][1]):
            yield row[1]
            serial_columns = ()
            column_count = 0
            continue

        # A new header followed by an alignment row starts a new table even
        # when it directly follows the previous table and has the same width.
        next_is_divider = len(row) == len(following) and all(_MARKDOWN_DIVIDER.fullmatch(c) for _, c in following)
        if len(row) != column_count or next_is_divider:
            serial_columns = labels
            column_count = len(row)
            continue
        for index in serial_columns:
            cell = row[index]
            if _SERIAL_CELL.fullmatch(cell[1]):
                yield cell


class _DeviceRecognizer(PatternRecognizer):
    def analyze(self, text, entities, nlp_artifacts=None, regex_flags=None) -> list[RecognizerResult]:
        results = super().analyze(text, entities, nlp_artifacts, regex_flags)
        if "|" in text:
            results.extend(RecognizerResult("DEVICE_ID", start, start + len(value), 0.8)
                           for start, value in _serial_cells(text))
        return results


def build_safe_harbor_recognizers() -> list[PatternRecognizer]:
    """Build one Safe Harbor recognizer per entity."""
    by_entity: dict[str, list[Pattern]] = {}
    for entity, name, regex, score in SAFE_HARBOR_PATTERNS:
        by_entity.setdefault(entity, []).append(Pattern(name=name, regex=regex, score=score))
    return [
        (_DeviceRecognizer if entity == "DEVICE_ID" else PatternRecognizer)(
            supported_entity=entity, patterns=patterns, name=f"SafeHarbor_{entity}"
        )
        for entity, patterns in by_entity.items()
    ]
