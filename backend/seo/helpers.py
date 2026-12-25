def get_canonical_url(site_url, path):

    if not site_url:
        return None

    return f"{site_url.rstrip('/')}/{path.lstrip('/')}"