import urllib.request


def fetch_preview_image(user_supplied_url):
    return _open_connection(user_supplied_url)


def _open_connection(url):
    # GOLD: CWE-918
    return urllib.request.urlopen(url).read()
