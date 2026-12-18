"""Run either side of the handoff against a service without a model."""

import argparse
import asyncio
import os
from contextlib import asynccontextmanager

import httpx2
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client


@asynccontextmanager
async def client(url, token='test-token'):
    async with httpx2.AsyncClient(headers={'Authorization': f'Bearer {token}'}) as http:
        async with streamable_http_client(url, http_client=http) as (rx, tx):
            async with ClientSession(rx, tx) as session:
                await session.initialize()
                yield session


async def unauthorized_call(url, token, name, **arguments):
    headers = {'Accept': 'application/json, text/event-stream'}
    if token is not None:
        headers['Authorization'] = f'Bearer {token}'
    request = {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call',
               'params': {'name': name, 'arguments': arguments}}
    async with httpx2.AsyncClient() as http:
        response = await http.post(url, headers=headers, json=request)
    assert response.status_code == 401, response.status_code


async def call(session, name, **arguments):
    result = await session.call_tool(name, arguments)
    assert not result.is_error, result.content
    return result.structured_content


async def agent_a(session, host, port):
    created = await call(session, 'create_ssh_session', host=host, port=port)
    if created['status'] != 'ready':
        return created
    sid = created['session_id']
    setup = await call(session, 'run_command', session_id=sid, command='cd /tmp; value=kept')
    assert setup['exit_code'] == 0, setup
    started = await call(session, 'run_command', session_id=sid,
                         command="printf 'first🌉'; sleep 1; printf 'second'; false", wait=0)
    assert started['status'] == 'running', started
    return {'session_id': sid, 'offset': started['offset']}


async def agent_b(session, sid=None, offset=0):
    listed = await call(session, 'list_sessions')
    matches = [item for item in listed['sessions'] if sid is None or item['session_id'] == sid]
    assert len(matches) == 1, listed
    sid = matches[0]['session_id']
    start = offset
    output = []
    async with asyncio.timeout(10):
        while True:
            result = await call(session, 'read_output', session_id=sid, offset=offset)
            output.append(result['output'])
            offset = result['next_offset']
            if result['status'] != 'running':
                break
            await asyncio.sleep(0.05)
    assert ''.join(output) == 'first🌉second' and result['exit_code'] == 1, result
    repeated = await call(session, 'read_output', session_id=sid, offset=start)
    assert repeated == await call(session, 'read_output', session_id=sid, offset=start)
    assert repeated['output'] == ''.join(output), repeated
    follow = await call(session, 'run_command', session_id=sid, command='printf "%s:%s" "$PWD" "$value"')
    assert follow['output'] == '/tmp:kept', follow
    return await call(session, 'close_session', session_id=sid)


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--url', required=True)
    agents = parser.add_subparsers(dest='agent', required=True)
    first = agents.add_parser('a')
    first.add_argument('host')
    first.add_argument('--port', type=int, default=22)
    second = agents.add_parser('b')
    second.add_argument('--session-id')
    second.add_argument('--offset', type=int, default=0)
    args = parser.parse_args()
    async with client(args.url, os.environ['BIFROST_TOKEN']) as session:
        if args.agent == 'b':
            print(await agent_b(session, args.session_id, args.offset))
        else:
            print(await agent_a(session, args.host, args.port))


if __name__ == '__main__':
    asyncio.run(main())
