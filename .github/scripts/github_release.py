"""GitHub CLI calls of the scripts that publish releases."""
import subprocess
import sys
import time

WAITS = (5, 15, 45)  # seconds before each further attempt


class GitHubError(RuntimeError):
    """GitHub did not do what it was asked to; the text holds its answer."""


def gh(*args, check=True):
    done = subprocess.run(['gh', *args], capture_output=True, text=True)
    if check and done.returncode:
        raise GitHubError(f"gh {' '.join(args[:3])}: {done.stderr.strip() or done.returncode}")
    return done


def retrying(publish, *args):
    """Call publish again when GitHub fails.

    Publish has to look up what exists and add only what is missing. About four
    in a thousand new releases fail on GitHub's side after their tag was made,
    and the next attempt succeeds.
    """
    for wait in WAITS:
        try:
            return publish(*args)
        except GitHubError as error:
            print(f'Trying again in {wait} s: {error}', file=sys.stderr, flush=True)
            time.sleep(wait)
    return publish(*args)
