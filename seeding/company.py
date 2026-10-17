"""
seeding/company.py - the design of TechsaConnect Lab (fake company, fake people).

This file is DATA only: who works here, their jobs, who manages whom, which groups
exist and which admin roles are legitimately assigned. seed.py reads it and creates
everything through Microsoft Graph.

This is the CLEAN baseline. The deliberate mess (leavers still active, SoD conflict,
over-powered app, hidden admin paths) is planted separately in Step 7 and written
down in answer_key.md, so it's always clear which problems were planted on purpose.

All names are invented. Any resemblance to real people is coincidental.
"""

COMPANY = "TechsaConnect Lab (seeded)"   # tag on every seeded user (companyName)

OFFICES = {
    "JHB": ("Johannesburg", "Johannesburg HQ"),
    "PTA": ("Pretoria", "Pretoria Office"),
    "CPT": ("Cape Town", "Cape Town Office"),
    "DBN": ("Durban", "Durban Office"),
}

# (first, last, job title, department, office, manager "first.last" or None)
PEOPLE = [
    # --- Executive (4) ---
    ("Azaldo", "Mazibuko", "Chief Executive Officer", "Executive", "JHB", None),
    ("Pieter", "van der Merwe", "Chief Financial Officer", "Executive", "JHB", "azaldo.mazibuko"),
    ("Lindiwe", "Dlamini", "Chief Operating Officer", "Executive", "PTA", "azaldo.mazibuko"),
    ("Sipho", "Mokoena", "Chief Technology Officer", "Executive", "JHB", "azaldo.mazibuko"),
    # --- Finance (10) ---
    ("Naledi", "Khumalo", "Finance Manager", "Finance", "JHB", "pieter.vandermerwe"),
    ("Johan", "Botha", "Accountant", "Finance", "JHB", "naledi.khumalo"),
    ("Ayesha", "Patel", "Accountant", "Finance", "DBN", "naledi.khumalo"),
    ("Kagiso", "Molefe", "Accountant", "Finance", "PTA", "naledi.khumalo"),
    ("Zanele", "Mthembu", "Accountant", "Finance", "JHB", "naledi.khumalo"),
    ("Tumelo", "Sithole", "Payments Clerk", "Finance", "JHB", "naledi.khumalo"),
    ("Fatima", "Ebrahim", "Payments Clerk", "Finance", "CPT", "naledi.khumalo"),
    ("Bongani", "Ndlovu", "Payments Clerk", "Finance", "JHB", "naledi.khumalo"),
    ("Riana", "Pretorius", "Financial Analyst", "Finance", "CPT", "naledi.khumalo"),
    ("Mpho", "Radebe", "Credit Controller", "Finance", "PTA", "naledi.khumalo"),
    # --- IT (10) ---
    ("Lerato", "Mahlangu", "IT Manager", "IT", "JHB", "sipho.mokoena"),
    ("Themba", "Zulu", "Helpdesk Technician", "IT", "JHB", "lerato.mahlangu"),
    ("Karabo", "Mabaso", "Helpdesk Technician", "IT", "PTA", "lerato.mahlangu"),
    ("Nomsa", "Cele", "Helpdesk Technician", "IT", "DBN", "lerato.mahlangu"),
    ("Ruan", "Steyn", "Systems Administrator", "IT", "JHB", "lerato.mahlangu"),
    ("Siyabonga", "Ngcobo", "Systems Administrator", "IT", "DBN", "lerato.mahlangu"),
    ("Priya", "Naidoo", "Software Developer", "IT", "CPT", "lerato.mahlangu"),
    ("Andile", "Shabalala", "Software Developer", "IT", "JHB", "lerato.mahlangu"),
    ("Chris", "Fourie", "Software Developer", "IT", "CPT", "lerato.mahlangu"),
    ("Tshepo", "Masilo", "Network Engineer", "IT", "PTA", "lerato.mahlangu"),
    # --- HR (6) ---
    ("Busisiwe", "Mkhize", "HR Manager", "HR", "JHB", "azaldo.mazibuko"),
    ("Lebogang", "Phiri", "Recruiter", "HR", "JHB", "busisiwe.mkhize"),
    ("Megan", "Jacobs", "Recruiter", "HR", "CPT", "busisiwe.mkhize"),
    ("Nokuthula", "Zwane", "Payroll Officer", "HR", "JHB", "busisiwe.mkhize"),
    ("Ntokozo", "Hadebe", "HR Business Partner", "HR", "DBN", "busisiwe.mkhize"),
    ("Ilse", "Venter", "HR Administrator", "HR", "PTA", "busisiwe.mkhize"),
    # --- Sales (14) ---
    ("Mandla", "Khoza", "Sales Manager", "Sales", "JHB", "lindiwe.dlamini"),
    ("Refilwe", "Moloi", "Account Representative", "Sales", "JHB", "mandla.khoza"),
    ("Jason", "Pillay", "Account Representative", "Sales", "DBN", "mandla.khoza"),
    ("Palesa", "Tau", "Account Representative", "Sales", "PTA", "mandla.khoza"),
    ("Werner", "du Plessis", "Account Representative", "Sales", "CPT", "mandla.khoza"),
    ("Nandi", "Buthelezi", "Account Representative", "Sales", "DBN", "mandla.khoza"),
    ("Kabelo", "Nkuna", "Account Representative", "Sales", "JHB", "mandla.khoza"),
    ("Sarah", "Adams", "Account Representative", "Sales", "CPT", "mandla.khoza"),
    ("Lwazi", "Gumede", "Account Representative", "Sales", "DBN", "mandla.khoza"),
    ("Ofentse", "Mashaba", "Account Representative", "Sales", "PTA", "mandla.khoza"),
    ("Yusuf", "Moosa", "Account Representative", "Sales", "JHB", "mandla.khoza"),
    ("Dineo", "Seabi", "Sales Coordinator", "Sales", "JHB", "mandla.khoza"),
    ("Hendrik", "Coetzee", "Key Account Manager", "Sales", "PTA", "mandla.khoza"),
    ("Gugu", "Ntuli", "Sales Analyst", "Sales", "JHB", "mandla.khoza"),
    # --- Operations (10) ---
    ("Sibusiso", "Mabuza", "Operations Manager", "Operations", "PTA", "lindiwe.dlamini"),
    ("Kamogelo", "Modise", "Logistics Coordinator", "Operations", "PTA", "sibusiso.mabuza"),
    ("Michelle", "Daniels", "Logistics Coordinator", "Operations", "CPT", "sibusiso.mabuza"),
    ("Musa", "Khanye", "Logistics Coordinator", "Operations", "DBN", "sibusiso.mabuza"),
    ("Thulani", "Mnguni", "Warehouse Supervisor", "Operations", "DBN", "sibusiso.mabuza"),
    ("Anele", "Cwele", "Fleet Manager", "Operations", "PTA", "sibusiso.mabuza"),
    ("Zodwa", "Nhlapo", "Procurement Officer", "Operations", "JHB", "sibusiso.mabuza"),
    ("Ricardo", "Fernandes", "Procurement Officer", "Operations", "JHB", "sibusiso.mabuza"),
    ("Lesedi", "Morake", "Operations Analyst", "Operations", "PTA", "sibusiso.mabuza"),
    ("Phumzile", "Dube", "Inventory Controller", "Operations", "DBN", "sibusiso.mabuza"),
    # --- Customer Support (6) ---
    ("Nompumelelo", "Sibiya", "Support Lead", "Customer Support", "DBN", "lindiwe.dlamini"),
    ("Keabetswe", "Motaung", "Support Agent", "Customer Support", "PTA", "nompumelelo.sibiya"),
    ("Ashwin", "Govender", "Support Agent", "Customer Support", "DBN", "nompumelelo.sibiya"),
    ("Thabo", "Letsoalo", "Support Agent", "Customer Support", "JHB", "nompumelelo.sibiya"),
    ("Carla", "Smit", "Support Agent", "Customer Support", "CPT", "nompumelelo.sibiya"),
    ("Xolani", "Mkhwanazi", "Support Agent", "Customer Support", "DBN", "nompumelelo.sibiya"),
]

DEPARTMENTS = ["Executive", "Finance", "IT", "HR", "Sales", "Operations", "Customer Support"]


def key(first: str, last: str) -> str:
    """'Pieter', 'van der Merwe' -> 'pieter.vandermerwe' (used as mailNickname and UPN prefix)."""
    return f"{first}.{last}".lower().replace(" ", "")


def dept_group(dept: str) -> str:
    return "DEPT-" + dept.replace(" ", "")


def _by_title(*titles: str) -> list[str]:
    return [key(f, l) for f, l, t, *_ in PEOPLE if t in titles]


MANAGER_TITLES = ("Chief Executive Officer", "Chief Financial Officer", "Chief Operating Officer",
                  "Chief Technology Officer", "Finance Manager", "IT Manager", "HR Manager",
                  "Sales Manager", "Operations Manager", "Support Lead", "Key Account Manager",
                  "Fleet Manager")

# Groups: name -> (description, user members, nested group members)
GROUPS: dict[str, tuple[str, list[str], list[str]]] = {
    **{dept_group(d): (f"All staff in the {d} department",
                       [key(f, l) for f, l, _t, dd, *_ in PEOPLE if dd == d], [])
       for d in DEPARTMENTS},
    "All-Staff": ("Everyone, via nested department groups", [],
                  [dept_group(d) for d in DEPARTMENTS]),
    "Managers": ("People managers and executives", _by_title(*MANAGER_TITLES), []),
    "Finance-Payments-Create": ("Can capture supplier payments", _by_title("Payments Clerk"), []),
    "Finance-Payments-Approve": ("Can approve supplier payments",
                                 ["naledi.khumalo", "pieter.vandermerwe"], []),
    "IT-Helpdesk": ("First-line IT support", _by_title("Helpdesk Technician"), []),
    "IT-Admins": ("IT administrators", ["lerato.mahlangu", *_by_title("Systems Administrator")], []),
}

# Legitimate admin role assignments (role display name -> users).
# Roles go to individual users: assigning roles to groups needs Entra ID P1.
ROLES: dict[str, list[str]] = {
    "Helpdesk Administrator": _by_title("Helpdesk Technician"),
    "User Administrator": ["lerato.mahlangu"],
}
