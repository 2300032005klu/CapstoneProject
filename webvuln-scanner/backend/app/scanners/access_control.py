"""Fixed lab resource comparisons; no identifier generation or account enumeration."""
from app.schemas.finding import Finding
from app.services.target_session import TargetSessionError, response_json, scoped_path, verify_identity


def _matches(data, check, owner_id, resource_id, marker=None):
    return (str(data.get(check.owner_field)) == owner_id
            and str(data.get(check.resource_field)) == resource_id
            and (marker is None or data.get(check.marker_field) == marker))


def check_access(sessions, check) -> list[Finding]:
    profile = sessions.profile
    requester = sessions.get(check.requester)
    owner = sessions.get(check.owner)
    own_url = scoped_path(profile, check.own_path)
    resource_url = scoped_path(profile, check.resource_path)
    requester_id = profile.identities[check.requester].identity_id
    owner_id = profile.identities[check.owner].identity_id

    # Both accounts must work, and the resource must really belong to the other user.
    own = response_json(*requester.get(own_url), expected_url=own_url)
    if not _matches(own, check, requester_id, check.own_resource_id):
        raise TargetSessionError("Access-control own-resource baseline did not match the configured owner/resource.")
    reference = response_json(*owner.get(resource_url), expected_url=resource_url)
    if not _matches(reference, check, owner_id, check.resource_id, check.protected_marker):
        raise TargetSessionError("Access-control owner reference did not match the protected resource.")
    verify_identity(owner, profile, check.owner)

    # Require a repeatable leak from the requester, with identity unchanged on both reads.
    for _ in range(2):
        verify_identity(requester, profile, check.requester)
        response, error = requester.get(resource_url, follow_redirects=False)
        if error or response is None or response.truncated:
            raise TargetSessionError("Access-control comparison could not complete.")
        if response.status_code in {401, 403, 404}:
            return []
        if response.status_code in {301, 302, 303, 307, 308}:
            return []  # login redirect is not protected-data evidence
        if response.status_code != 200:
            raise TargetSessionError("Unexpected status during access-control comparison.")
        if response.content_type.split(";", 1)[0].strip().lower() != "application/json":
            return []  # an HTTP-200 HTML login page is not a resource leak
        data = response_json(response, None, resource_url)
        if not _matches(data, check, owner_id, check.resource_id, check.protected_marker):
            return []
        verify_identity(requester, profile, check.requester)
    return [Finding.create(
        module="access", title="Broken Object-Level Authorization", url=resource_url,
        parameter=check.resource_field,
        evidence=(f"Configured case {check.case_id}: identity {requester_id} read its own resource successfully, "
                  f"then received HTTP 200 for resource {check.resource_id} owned by identity {owner_id} twice. "
                  "Owner/resource fields and the configured protected marker matched the owner's authorized "
                  "reference response. Requester identity was verified before and after each comparison. "
                  "Credentials and protected content are omitted."),
    )]
