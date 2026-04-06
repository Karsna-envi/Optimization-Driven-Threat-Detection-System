def mask_phone(phone):
    if not phone or len(phone) < 4:
        return "XXXXX"
    return "XXXXX-" + phone[-4:]


def mask_aadhaar(aadhaar):
    if not aadhaar or len(aadhaar) < 4:
        return "XXXX-XXXX-XXXX"
    return "XXXX-XXXX-" + aadhaar[-4:]


def mask_bank(bank):
    if not bank or len(bank) < 4:
        return "XXXX"
    return "XXXX" + bank[-4:]


def mask_data(data):
    """
    Mask sensitive fields for suspicious users
    """

    return {
        "name": data.get("name", "N/A"),
        "phone": mask_phone(data.get("phone", "")),
        "aadhaar": mask_aadhaar(data.get("aadhaar", "")),
        "pan": data.get("pan", "N/A"),  # PAN usually not masked
        "bank": mask_bank(data.get("bank", "")),
        "balance": "RESTRICTED"
    }