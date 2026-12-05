"""DNS Authenticator for enum."""
import logging
import time
import uuid
from typing import Any
from typing import Callable
from typing import cast
from typing import Optional

import requests

from certbot import errors
from certbot.plugins import dns_common
from certbot.plugins.dns_common import CredentialsConfiguration

logger = logging.getLogger(__name__)

API_URL = 'https://api.enum.co'

# How long one change may take, including waiting for an open change to the same record set.
CHANGE_TIMEOUT = 300.0

# WaitOperation holds the request open for at most 60 seconds.
WAIT_SLICE = 60.0

POLL_INTERVAL = 2.0

RETRYABLE_REASONS = ('RATE_LIMITED', 'UNAVAILABLE', 'INTERNAL', 'REQUEST_IN_PROGRESS', 'CANCELLED')

ENDED_STATES = ('OPERATION_STATE_SUCCEEDED', 'OPERATION_STATE_FAILED', 'OPERATION_STATE_CANCELLED')


class Authenticator(dns_common.DNSAuthenticator):
    """DNS Authenticator for enum

    This Authenticator uses the enum API to fulfill a dns-01 challenge.
    """

    description = 'Obtain certificates using a DNS TXT record (if you are using enum for DNS).'
    ttl = 60

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.credentials: Optional[CredentialsConfiguration] = None

    @classmethod
    def add_parser_arguments(cls, add: Callable[..., None],
                             default_propagation_seconds: int = 30) -> None:
        super().add_parser_arguments(add, default_propagation_seconds)
        add('credentials', help='enum credentials INI file.')

    def more_info(self) -> str:
        return 'This plugin configures a DNS TXT record to respond to a dns-01 challenge using ' + \
               'the enum API.'

    def _setup_credentials(self) -> None:
        self.credentials = self._configure_credentials(
            'credentials',
            'enum credentials INI file',
            {
                'api_key': 'API key of an enum service account',
                'project_id': 'ID of the enum project containing the DNS zone',
            }
        )

    def _perform(self, domain: str, validation_name: str, validation: str) -> None:
        self._get_enum_client().add_txt_record(domain, validation_name, validation, self.ttl)

    def _cleanup(self, domain: str, validation_name: str, validation: str) -> None:
        self._get_enum_client().del_txt_record(domain, validation_name, validation)

    def _get_enum_client(self) -> "_EnumClient":
        if not self.credentials:  # pragma: no cover
            raise errors.Error("Plugin has not been prepared.")
        return _EnumClient(cast(str, self.credentials.conf('api_key')),
                           cast(str, self.credentials.conf('project_id')))


class _ApiError(Exception):
    """A failed enum API request. `reason` is the enum error reason, such as NOT_FOUND."""

    def __init__(self, status_code: int, reason: str, metadata: dict[str, str],
                 retry_delay: Optional[float]) -> None:
        super().__init__(f'{reason} (HTTP {status_code})' if reason else f'HTTP {status_code}')
        self.status_code = status_code
        self.reason = reason
        self.metadata = metadata
        self.retry_delay = retry_delay


class _EnumClient:
    """
    Encapsulates all communication with the enum API.
    """

    def __init__(self, api_key: str, project_id: str) -> None:
        self.project_id = project_id
        self.session = requests.Session()
        self.session.headers.update({'Authorization': f'Bearer {api_key}'})

    def add_txt_record(self, domain: str, record_name: str, record_content: str,
                       record_ttl: int) -> None:
        """
        Add a TXT record value and wait until enum serves it.

        Only this value is added, so the challenges for a wildcard and its base domain, which
        share one name, do not replace each other.

        :param str domain: The domain to use to look up the enum zone.
        :param str record_name: The record name (typically beginning with '_acme-challenge.').
        :param str record_content: The record content (typically the challenge validation).
        :param int record_ttl: The record TTL (number of seconds that the record may be cached).
        :raises certbot.errors.PluginError: if the value could not be added
        """

        try:
            zone_id = self._find_zone_id(domain)

            self._change('enum.api.v1.DnsRecordSetService/AddDnsRecordSetValue', {
                'projectId': self.project_id,
                'zoneId': zone_id,
                'name': record_name.lower(),
                'type': 'TXT',
                'timeToLive': f'{record_ttl}s',
                'value': {'content': f'"{record_content}"'},
            })
        except _ApiError as e:
            raise errors.PluginError(f'Error adding TXT record using the enum API: {e}'
                                     f'{_hint(e)}')

        logger.debug('Successfully added TXT record %s', record_name)

    def del_txt_record(self, domain: str, record_name: str, record_content: str) -> None:
        """
        Remove a TXT record value and wait until enum no longer serves it.

        Only the value matching the record's content is removed, so records created concurrently
        (e.g., for a wildcard and its base domain) are not deleted.

        Failures are logged, but not raised.

        :param str domain: The domain to use to look up the enum zone.
        :param str record_name: The record name (typically beginning with '_acme-challenge.').
        :param str record_content: The record content (typically the challenge validation).
        """

        try:
            zone_id = self._find_zone_id(domain)

            self._change('enum.api.v1.DnsRecordSetService/RemoveDnsRecordSetValue', {
                'projectId': self.project_id,
                'zoneId': zone_id,
                'name': record_name.lower(),
                'type': 'TXT',
                'content': f'"{record_content}"',
            })
        except _ApiError as e:
            if e.reason == 'NOT_FOUND':
                logger.debug('TXT record %s already removed', record_name)
                return

            logger.warning('Error deleting TXT record using the enum API: %s', e)
            return
        except errors.PluginError as e:
            logger.warning('Error deleting TXT record using the enum API: %s', e)
            return

        logger.debug('Successfully deleted TXT record %s', record_name)

    def _find_zone_id(self, domain: str) -> str:
        """
        Find the zone_id for a given domain.

        :param str domain: The domain for which to find the zone_id.
        :returns: The zone_id, if found.
        :rtype: str
        :raises certbot.errors.PluginError: if no zone_id is found.
        """

        for zone_name_guess in dns_common.base_domain_name_guesses(domain.lower()):
            try:
                body = self._call('enum.api.v1.DnsZoneService/ListDnsZones', {
                    'projectId': self.project_id,
                    'name': zone_name_guess,
                })
            except _ApiError as e:
                if e.reason == 'INVALID_ARGUMENT':
                    continue
                raise errors.PluginError(f'Error finding zone using the enum API: {e}{_hint(e)}')

            for zone in body.get('dnsZones', []):
                # A zone being deleted can exist next to a new zone of the same name.
                if zone.get('state') != 'RESOURCE_STATE_DELETING':
                    zone_id: str = zone['id']
                    logger.debug('Found zone_id of %s for %s using name %s',
                                 zone_id, domain, zone_name_guess)
                    return zone_id

        raise errors.PluginError(f'Unable to find an enum zone for {domain}.')

    def _change(self, method: str, data: dict[str, Any]) -> None:
        """
        Send a change and wait until its operation has succeeded.

        While another change to the same record set is open, wait for it to end and send the
        change again. The same request ID makes a resend after a lost answer safe.

        :raises _ApiError: if the request fails
        :raises certbot.errors.PluginError: if the change failed, was cancelled or did not end in time
        """

        deadline = time.monotonic() + CHANGE_TIMEOUT
        data = {**data, 'requestId': uuid.uuid4().hex}

        while True:
            try:
                body = self._call(method, data, deadline)
                break
            except _ApiError as e:
                open_id = e.metadata.get('operation_id')
                if e.reason != 'OPERATION_IN_PROGRESS' or not open_id:
                    raise
                logger.debug('Waiting for open operation %s before sending the change again',
                             open_id)
                self._wait({'id': open_id}, deadline)

        operation = body.get('operation')
        if not operation:
            return

        operation = self._wait(operation, deadline)

        state = operation.get('state')
        if state == 'OPERATION_STATE_CANCELLED':
            raise errors.PluginError(f'enum operation {operation.get("id")} was cancelled')
        if state == 'OPERATION_STATE_FAILED':
            reason = (operation.get('error') or {}).get('reason', 'unknown reason')
            raise errors.PluginError(f'enum operation {operation.get("id")} failed: {reason}')

    def _wait(self, operation: dict[str, Any], deadline: float) -> dict[str, Any]:
        """
        Wait until an operation has ended and return it.

        :raises certbot.errors.PluginError: if the operation has not ended by the deadline
        """

        use_get = False

        while operation.get('state') not in ENDED_STATES:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise errors.PluginError(
                    f'enum operation {operation.get("id")} did not end within '
                    f'{int(CHANGE_TIMEOUT)} seconds (state {operation.get("state")}); '
                    f'check the record set with `enumctl operations get {operation.get("id")}`')

            if use_get:
                time.sleep(min(POLL_INTERVAL, remaining))
                body = self._call('enum.api.v1.OperationService/GetOperation',
                                  {'id': operation['id']}, deadline)
            else:
                timeout = max(1, int(min(WAIT_SLICE, remaining)))
                try:
                    body = self._call('enum.api.v1.OperationService/WaitOperation',
                                      {'id': operation['id'], 'timeout': f'{timeout}s'}, deadline,
                                      http_timeout=timeout + 30)
                except _ApiError as e:
                    if e.reason != 'TOO_MANY_WAITS':
                        raise
                    use_get = True
                    continue

            operation = body.get('operation') or operation

        return operation

    def _call(self, method: str, data: dict[str, Any], deadline: Optional[float] = None,
              http_timeout: float = 30) -> dict[str, Any]:
        """
        Send one request, retrying reasons enum marks as retryable until the deadline.

        :raises _ApiError: if the request fails
        :raises certbot.errors.PluginError: if enum cannot be reached
        """

        if deadline is None:
            deadline = time.monotonic() + CHANGE_TIMEOUT

        while True:
            try:
                response = self.session.post(f'{API_URL}/{method}', json=data,
                                             timeout=http_timeout)
            except requests.RequestException as e:
                raise errors.PluginError(f'Error communicating with the enum API: {e}')

            if response.status_code == 200:
                try:
                    return cast(dict[str, Any], response.json())
                except ValueError:
                    return {}

            error = _api_error(response)

            if error.reason not in RETRYABLE_REASONS:
                raise error

            delay = error.retry_delay if error.retry_delay is not None else POLL_INTERVAL
            if time.monotonic() + delay > deadline:
                raise error

            logger.debug('enum API answered %s, retrying in %.1f seconds', error, delay)
            time.sleep(delay)


def _api_error(response: requests.Response) -> _ApiError:
    """Read the reason, its metadata and the retry delay from an enum API error response."""

    try:
        body = response.json()
    except ValueError:
        body = {}

    if not isinstance(body, dict):
        body = {}

    reason = ''
    metadata: dict[str, str] = {}
    retry_delay: Optional[float] = None

    for detail in body.get('details') or []:
        debug = detail.get('debug') or {}
        if detail.get('type') == 'google.rpc.ErrorInfo' and debug.get('domain') == 'enum.co':
            reason = debug.get('reason', '')
            metadata = debug.get('metadata') or {}
        elif detail.get('type') == 'google.rpc.RetryInfo':
            retry_delay = _seconds(debug.get('retryDelay'))

    # The message is the reason when the details are missing.
    if not reason:
        reason = str(body.get('message', ''))

    return _ApiError(response.status_code, reason, metadata, retry_delay)


def _seconds(duration: Any) -> Optional[float]:
    """Parse a JSON duration such as "1.5s"."""

    if not isinstance(duration, str) or not duration.endswith('s'):
        return None
    try:
        return float(duration[:-1])
    except ValueError:
        return None


def _hint(error: _ApiError) -> str:
    if error.reason in ('UNAUTHENTICATED', 'PERMISSION_DENIED'):
        return ' (Did you provide a valid API key and project ID?)'
    return ''
