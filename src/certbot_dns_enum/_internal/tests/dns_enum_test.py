"""Tests for certbot_dns_enum._internal.dns_enum."""

import sys
import unittest
from unittest import mock

import pytest
import requests

from certbot import errors
from certbot.compat import os
from certbot.plugins import dns_test_common
from certbot.plugins.dns_test_common import DOMAIN
from certbot.tests import util as test_util

API_KEY = 'an-api-key'
PROJECT_ID = 'proj-01kmyy3t719crcnrrvk1mgyjd0'
ZONE_ID = 'dnszone-01m23faytfe84sxabv306xjee2'
OP_ID = 'op-01kmz0d7q3a8h2k6p0r4s7t1vb'
OPEN_OP_ID = 'op-01kmz0d7q3a8h2k6p0r4s7t1vc'


class AuthenticatorTest(test_util.TempDirTestCase, dns_test_common.BaseAuthenticatorTest):

    def setUp(self):
        from certbot_dns_enum._internal.dns_enum import Authenticator

        super().setUp()

        path = os.path.join(self.tempdir, 'file.ini')
        dns_test_common.write({"enum_api_key": API_KEY, "enum_project_id": PROJECT_ID}, path)

        self.config = mock.MagicMock(enum_credentials=path,
                                     enum_propagation_seconds=0)  # don't wait during tests

        self.auth = Authenticator(self.config, "enum")

        self.mock_client = mock.MagicMock()
        # _get_enum_client | pylint: disable=protected-access
        setattr(self.auth, '_get_enum_client', mock.MagicMock(return_value=self.mock_client))

    @test_util.patch_display_util()
    def test_perform(self, unused_mock_get_utility):
        self.auth.perform([self.achall])

        expected = [mock.call.add_txt_record(DOMAIN, '_acme-challenge.'+DOMAIN, mock.ANY, 60)]
        assert expected == self.mock_client.mock_calls

    def test_cleanup(self):
        # _attempt_cleanup | pylint: disable=protected-access
        self.auth._attempt_cleanup = True
        self.auth.cleanup([self.achall])

        expected = [mock.call.del_txt_record(DOMAIN, '_acme-challenge.'+DOMAIN, mock.ANY)]
        assert expected == self.mock_client.mock_calls


def _response(status_code, body):
    response = mock.MagicMock(status_code=status_code)
    if body is None:
        response.json.side_effect = ValueError
    else:
        response.json.return_value = body
    return response


def _error(status_code, reason, metadata=None, retry_delay=None):
    details = [{'type': 'google.rpc.ErrorInfo', 'value': '...',
                'debug': {'reason': reason, 'domain': 'enum.co', 'metadata': metadata or {}}}]
    if retry_delay:
        details.append({'type': 'google.rpc.RetryInfo', 'value': '...',
                        'debug': {'retryDelay': retry_delay}})
    return _response(status_code, {'code': 'x', 'message': reason, 'details': details})


def _zones(*zones):
    return _response(200, {'dnsZones': list(zones)})


def _zone(state='RESOURCE_STATE_READY', zone_id=ZONE_ID):
    return {'id': zone_id, 'name': DOMAIN, 'state': state}


def _operation(state, op_id=OP_ID, reason=None):
    op = {'id': op_id, 'state': state}
    if reason:
        op['error'] = {'reason': reason}
    return op


def _changed(state):
    return _response(200, {'dnsRecordSet': {}, 'operation': _operation(state)})


def _waited(state, op_id=OP_ID, reason=None):
    return _response(200, {'operation': _operation(state, op_id, reason)})


class EnumClientTest(unittest.TestCase):

    record_name = "_acme-challenge." + DOMAIN
    record_content = "bar"
    record_ttl = 60

    def setUp(self):
        from certbot_dns_enum._internal.dns_enum import _EnumClient

        self.client = _EnumClient(API_KEY, PROJECT_ID)

        self.post = mock.MagicMock()
        self.client.session.post = self.post

        patcher = mock.patch('certbot_dns_enum._internal.dns_enum.time.sleep')
        self.sleep = patcher.start()
        self.addCleanup(patcher.stop)

    def _calls(self):
        return [(call.args[0].rsplit('/', 1)[1], call.kwargs['json'])
                for call in self.post.call_args_list]

    def _methods(self):
        return [method for method, _ in self._calls()]

    def _add(self, domain=DOMAIN):
        self.client.add_txt_record(domain, self.record_name, self.record_content, self.record_ttl)

    def test_authorization_header(self):
        assert self.client.session.headers['Authorization'] == 'Bearer ' + API_KEY

    def test_add_txt_record_waits_for_operation(self):
        self.post.side_effect = [
            _zones(_zone()),
            _changed('OPERATION_STATE_PENDING'),
            _waited('OPERATION_STATE_RUNNING'),
            _waited('OPERATION_STATE_SUCCEEDED'),
        ]

        self._add()

        calls = self._calls()
        assert calls[0] == ('ListDnsZones', {'projectId': PROJECT_ID, 'name': DOMAIN})

        method, body = calls[1]
        assert method == 'AddDnsRecordSetValue'
        assert body['requestId']
        assert {k: v for k, v in body.items() if k != 'requestId'} == {
            'projectId': PROJECT_ID,
            'zoneId': ZONE_ID,
            'name': self.record_name,
            'type': 'TXT',
            'timeToLive': '60s',
            'value': {'content': '"bar"'},
        }

        assert calls[2] == ('WaitOperation', {'id': OP_ID, 'timeout': '60s'})
        assert calls[3][0] == 'WaitOperation'

    def test_add_txt_record_operation_already_succeeded(self):
        self.post.side_effect = [_zones(_zone()), _changed('OPERATION_STATE_SUCCEEDED')]

        self._add()

        assert self._methods() == ['ListDnsZones', 'AddDnsRecordSetValue']

    def test_add_txt_record_operation_failed(self):
        self.post.side_effect = [
            _zones(_zone()),
            _changed('OPERATION_STATE_PENDING'),
            _waited('OPERATION_STATE_FAILED', reason='RECORD_SET_CONFLICT'),
        ]

        with pytest.raises(errors.PluginError, match='RECORD_SET_CONFLICT'):
            self._add()

    def test_add_txt_record_operation_cancelled(self):
        self.post.side_effect = [
            _zones(_zone()),
            _changed('OPERATION_STATE_PENDING'),
            _waited('OPERATION_STATE_CANCELLED'),
        ]

        with pytest.raises(errors.PluginError, match='cancelled'):
            self._add()

    def test_add_txt_record_operation_does_not_end(self):
        self.post.side_effect = [_zones(_zone()), _changed('OPERATION_STATE_RUNNING')]

        with mock.patch('certbot_dns_enum._internal.dns_enum.CHANGE_TIMEOUT', 0):
            with pytest.raises(errors.PluginError, match='did not end'):
                self._add()

    def test_add_txt_record_waits_for_open_operation(self):
        self.post.side_effect = [
            _zones(_zone()),
            _error(409, 'OPERATION_IN_PROGRESS', {'operation_id': OPEN_OP_ID}),
            _waited('OPERATION_STATE_SUCCEEDED', op_id=OPEN_OP_ID),
            _changed('OPERATION_STATE_PENDING'),
            _waited('OPERATION_STATE_SUCCEEDED'),
        ]

        self._add()

        calls = self._calls()
        assert self._methods() == ['ListDnsZones', 'AddDnsRecordSetValue', 'WaitOperation',
                                   'AddDnsRecordSetValue', 'WaitOperation']
        assert calls[2][1]['id'] == OPEN_OP_ID
        assert calls[1][1]['requestId'] == calls[3][1]['requestId']

    def test_add_txt_record_too_many_waits_gets_operation(self):
        self.post.side_effect = [
            _zones(_zone()),
            _changed('OPERATION_STATE_PENDING'),
            _error(429, 'TOO_MANY_WAITS'),
            _waited('OPERATION_STATE_RUNNING'),
            _waited('OPERATION_STATE_SUCCEEDED'),
        ]

        self._add()

        assert self._methods() == ['ListDnsZones', 'AddDnsRecordSetValue', 'WaitOperation',
                                   'GetOperation', 'GetOperation']

    def test_add_txt_record_retries_rate_limited(self):
        self.post.side_effect = [
            _zones(_zone()),
            _error(429, 'RATE_LIMITED', retry_delay='1.5s'),
            _changed('OPERATION_STATE_SUCCEEDED'),
        ]

        self._add()

        assert self._methods() == ['ListDnsZones', 'AddDnsRecordSetValue',
                                   'AddDnsRecordSetValue']
        self.sleep.assert_called_once_with(1.5)

    def test_add_txt_record_subdomain_zone_guesses(self):
        self.post.side_effect = [
            _zones(),
            _zones(_zone()),
            _changed('OPERATION_STATE_SUCCEEDED'),
        ]

        self._add('www.' + DOMAIN)

        assert [body['name'] for _, body in self._calls()[:2]] == ['www.' + DOMAIN, DOMAIN]

    def test_add_txt_record_skips_deleting_zone(self):
        self.post.side_effect = [
            _zones(_zone('RESOURCE_STATE_DELETING', 'dnszone-old'), _zone()),
            _changed('OPERATION_STATE_SUCCEEDED'),
        ]

        self._add()

        assert self._calls()[1][1]['zoneId'] == ZONE_ID

    def test_add_txt_record_zone_not_found(self):
        self.post.return_value = _zones()

        with pytest.raises(errors.PluginError, match='Unable to find'):
            self._add()

    def test_add_txt_record_unauthenticated(self):
        self.post.return_value = _error(401, 'UNAUTHENTICATED')

        with pytest.raises(errors.PluginError, match='UNAUTHENTICATED.*valid API key'):
            self._add()

        assert self.post.call_count == 1

    def test_add_txt_record_error(self):
        self.post.side_effect = [
            _zones(_zone()),
            _error(400, 'INVALID_ARGUMENT', {'field': 'name'}),
        ]

        with pytest.raises(errors.PluginError, match='INVALID_ARGUMENT'):
            self._add()

    def test_add_txt_record_error_without_details(self):
        self.post.side_effect = [_zones(_zone()), _response(400, None)]

        with pytest.raises(errors.PluginError, match='HTTP 400'):
            self._add()

    def test_add_txt_record_connection_error(self):
        self.post.side_effect = requests.ConnectionError('connection refused')

        with pytest.raises(errors.PluginError, match='connection refused'):
            self._add()

    def test_del_txt_record_waits_for_operation(self):
        self.post.side_effect = [
            _zones(_zone()),
            _changed('OPERATION_STATE_PENDING'),
            _waited('OPERATION_STATE_SUCCEEDED'),
        ]

        self.client.del_txt_record(DOMAIN, self.record_name, self.record_content)

        method, body = self._calls()[1]
        assert method == 'RemoveDnsRecordSetValue'
        assert {k: v for k, v in body.items() if k != 'requestId'} == {
            'projectId': PROJECT_ID,
            'zoneId': ZONE_ID,
            'name': self.record_name,
            'type': 'TXT',
            'content': '"bar"',
        }
        assert self._methods()[2] == 'WaitOperation'

    def test_del_txt_record_already_gone(self):
        self.post.side_effect = [_zones(_zone()), _error(404, 'NOT_FOUND')]

        self.client.del_txt_record(DOMAIN, self.record_name, self.record_content)

    def test_del_txt_record_zone_not_found(self):
        self.post.return_value = _zones()

        self.client.del_txt_record(DOMAIN, self.record_name, self.record_content)

    def test_del_txt_record_error(self):
        self.post.side_effect = [_zones(_zone()), _response(500, None)]

        self.client.del_txt_record(DOMAIN, self.record_name, self.record_content)

    def test_del_txt_record_operation_failed(self):
        self.post.side_effect = [
            _zones(_zone()),
            _changed('OPERATION_STATE_PENDING'),
            _waited('OPERATION_STATE_FAILED', reason='INTERNAL'),
        ]

        self.client.del_txt_record(DOMAIN, self.record_name, self.record_content)


if __name__ == "__main__":
    sys.exit(pytest.main(sys.argv[1:] + [__file__]))  # pragma: no cover
