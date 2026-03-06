import os
import json
import datetime
import time
import logging
import re
import requests
import azure.functions as func
from .sentinel_connector import AzureSentinelConnector
from .state_manager import StateManager

WORKSPACE_ID = os.environ['AzureSentinelWorkspaceId']
SHARED_KEY = os.environ['AzureSentinelSharedKey']
MERAKI_API_KEY = os.environ['MerakiApiKey']
MERAKI_BASE_URL = os.environ.get('MerakiBaseUrl', 'http://localhost:8000')
logAnalyticsUri = os.environ.get('logAnalyticsUri')

LOG_TYPE = 'CiscoMeraki'
SCRIPT_EXECUTION_INTERVAL_MINUTES = 10
MAX_PERIOD_MINUTES = 60
AZURE_FUNC_MAX_EXECUTION_TIME_MINUTES = 9

if logAnalyticsUri in (None, '') or str(logAnalyticsUri).isspace():
    logAnalyticsUri = 'https://' + WORKSPACE_ID + '.ods.opinsights.azure.com'

pattern = r"https:\/\/([\w\-]+)\.ods\.opinsights\.azure.([a-zA-Z\.]+)$"
match = re.match(pattern, str(logAnalyticsUri))
if not match:
    raise Exception("Invalid Log Analytics Uri.")


def main(mytimer: func.TimerRequest):
    logging.getLogger().setLevel(logging.INFO)
    start_time = time.time()

    logging.info(
        f'CiscoMeraki connector started. '
        f'WORKSPACE_ID: {WORKSPACE_ID} '
        f'logAnalyticsUri: {logAnalyticsUri} '
        f'LOG_TYPE: {LOG_TYPE}'
    )

    file_storage_connection_string = os.environ['AzureWebJobsStorage']
    state_manager = StateManager(connection_string=file_storage_connection_string)

    last_ts = state_manager.get()
    if last_ts:
        created_after = last_ts
        logging.info(f'Resuming from last checkpoint: {created_after}')
    else:
        created_after = (
            datetime.datetime.utcnow()
            - datetime.timedelta(minutes=SCRIPT_EXECUTION_INTERVAL_MINUTES)
        ).strftime('%Y-%m-%dT%H:%M:%SZ')
        logging.info(f'No checkpoint found. Fetching from: {created_after}')

    sentinel = AzureSentinelConnector(
        workspace_id=WORKSPACE_ID,
        logAnalyticsUri=logAnalyticsUri,
        shared_key=SHARED_KEY,
        log_type=LOG_TYPE,
        queue_size=10000
    )

    last_event_ts = None

    with sentinel:
        for events in get_events(
            start_time=start_time,
            created_after=created_after,
        ):
            for event in events:
                parsed = parse_event(event)
                sentinel.send(parsed)

            if events:
                last_event_ts = events[-1].get('ts')

    if last_event_ts:
        state_manager.post(last_event_ts)
        logging.info(f'Checkpoint saved: {last_event_ts}')

    if sentinel.failed_sent_events_number:
        logging.error(
            f'Script finished with errors. '
            f'Sent: {sentinel.successfull_sent_events_number} '
            f'Failed: {sentinel.failed_sent_events_number}'
        )
        exit(1)
    else:
        logging.info(
            f'Script finished successfully. '
            f'Sent: {sentinel.successfull_sent_events_number} events.'
        )


def parse_event(event: dict) -> dict:
    """
    Maps raw Meraki API response fields to Sentinel table columns.

    CARE PATCHES THIS FUNCTION.
    Each event.get("<field>") call on the right-hand side is a direct
    reference to the API response field name. If the API renames a field,
    CARE updates the string inside event.get() to the new field name.
    """
    return {
        'Timestamp_t':       event.get('ts'),
        'EventType_s':       event.get('event_type'),
        'ClientName_s':      event.get('client_name'),
        'ClientMac_s':       event.get('client_mac'),
        'DeviceMac_s':       event.get('deviceMac'),
        'ClientIp_s':        event.get('client_ip'),
        'SrcIp_s':           event.get('src_ip'),
        'DestIp_s':          event.get('dest_ip'),
        'Protocol_s':        event.get('protocol'),
        'Uri_s':             event.get('uri'),
        'CanonicalName_s':   event.get('canonicalName'),
        'DestinationPort_d': event.get('destinationPort'),
        'FileHash_s':        event.get('fileHash'),
        'FileType_s':        event.get('fileType'),
        'FileSizeBytes_d':   event.get('fileSizeBytes'),
        'Disposition_s':     event.get('disposition'),
        'Action_s':          event.get('action'),
        'Priority_s':        event.get('priority'),
        'Classification_s':  event.get('classification'),
        'Blocked_b':         event.get('blocked'),
        'Message_s':         event.get('message'),
        'Signature_s':       event.get('signature'),
        'SigSource_s':       event.get('sigSource'),
        'RuleId_s':          event.get('ruleId'),
    }


def get_events(start_time, created_after, limit=500):
    """
    Polls the Meraki events endpoint with pagination.
    Yields batches of raw event dicts.
    """
    headers = {
        'X-Cisco-Meraki-API-Key': MERAKI_API_KEY,
        'Content-Type': 'application/json'
    }

    url = f'{MERAKI_BASE_URL}/v1/events'

    params = {
        'startingAfter': created_after,
        'perPage': limit,
    }

    while True:
        logging.info(f'Fetching events from {url} params={params}')
        response = requests.get(url, headers=headers, params=params, timeout=30)
        response.raise_for_status()

        data = response.json()
        events = data if isinstance(data, list) else data.get('events', [])

        logging.info(f'Received {len(events)} event(s)')
        yield events

        if check_if_time_is_over(start_time, SCRIPT_EXECUTION_INTERVAL_MINUTES, AZURE_FUNC_MAX_EXECUTION_TIME_MINUTES):
            logging.info('Stopping: execution time limit reached')
            break

        if len(events) < limit:
            logging.info('Stopping: no more pages')
            break

        # Advance cursor to last event timestamp for next page
        params['startingAfter'] = events[-1].get('ts', created_after)


def check_if_time_is_over(start_time, interval_minutes, max_exec_minutes):
    max_minutes = min(interval_minutes, max_exec_minutes)
    max_time = max_minutes * 60 - 30 if max_minutes > 1 else 50
    return (time.time() - start_time) > max_time 