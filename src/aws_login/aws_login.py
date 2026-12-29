#!/usr/bin/env python
# -*- coding: UTF-8 -*-

'''
A simple tool to dump session credentials or open the AWS Management Console as a given user identity.

Can get credentials from env, or named config, or SSO login.

(c) Copyright Dave Heller 2025
'''

import boto3
import botocore.exceptions
import datetime
import json
import logging
import os
import pyperclip
import sys
import time
import requests
import subprocess
import urllib.parse
import webbrowser

from optparse import OptionParser
from pathlib import Path
from urllib.parse import urlparse


# --------------------------------------------------------------------------------------------------
# Functions...
# --------------------------------------------------------------------------------------------------
def construct_federated_url(ctx):
    '''
    Construct a URL that can open the AWS Console for a given user identity.

    Using the credentials from ctx.session, create the "getSigninToken" request
    and send it, then use the token to build the console URL.
    '''

    aws_federated_signin_endpoint = 'https://signin.aws.amazon.com/federation'

    credentials = ctx.session.get_credentials()

    session_data = {
        'sessionId': credentials.access_key,
        'sessionKey': credentials.secret_key,
        'sessionToken': credentials.token,
    }

    # Make a request to the AWS federation endpoint to get a sign-in token.
    s = requests.Session()
    r = requests.Request(
        'GET',
        aws_federated_signin_endpoint,
        params={
            'Action': 'getSigninToken',
            'DurationSeconds': str(datetime.timedelta(hours=12).seconds),
            'Session': json.dumps(session_data),
        },
    ).prepare()
    logging.info('1. The "getSigninToken" request is: %s' % r.url)
    response = s.send(r)
    response.raise_for_status()

    signin_token = json.loads(response.text)
    logging.info('Got "SigninToken" token from the AWS sign-in federation endpoint.')

    # Make a federated URL that can be used to sign into the AWS Management Console.
    query_string = urllib.parse.urlencode(
        {
            'Action': 'login',
            'Destination': 'https://console.aws.amazon.com/',
            'SigninToken': signin_token['SigninToken'],
        }
    )
    federated_url = f'{aws_federated_signin_endpoint}?{query_string}'
    logging.info('2. The "login" request is: %s' % federated_url)

    return federated_url


def get_session_token(ctx):
    '''
    Get session credentials from static credentials, update ctx.session with the new credentials.
    '''

    sts_client = ctx.session.client('sts')

    response = sts_client.get_session_token(
        DurationSeconds = 3600,  # TODO make configurable
    )

    new_session = boto3.Session(
        aws_access_key_id = response['Credentials']['AccessKeyId'],
        aws_secret_access_key = response['Credentials']['SecretAccessKey'],
        aws_session_token = response['Credentials']['SessionToken']
    )
    ctx.session = new_session


def get_federation_token(ctx):
    '''
    Get federated credentials from static credentials, update ctx.session with the new credentials.
    '''

    sts_client = ctx.session.client('sts')

    response = sts_client.get_federation_token(
        DurationSeconds = 3600,  # TODO make configurable
        Name = options.role_session_name,
        # Permissions are the intersection of IAM user policies and PolicyArns, see docs.
        PolicyArns = [{'arn': 'arn:aws:iam::aws:policy/AdministratorAccess'}]
    )

    new_session = boto3.Session(
        aws_access_key_id = response['Credentials']['AccessKeyId'],
        aws_secret_access_key = response['Credentials']['SecretAccessKey'],
        aws_session_token = response['Credentials']['SessionToken']
    )
    ctx.session = new_session


def assume_roles(ctx):
    '''
    Do one or more assumeRoles on a list of Arns, update ctx.session with the final credentials.
    '''

    roles = read_list_from_input('--assume-roles', options.assume_roles)

    for role in roles:

        sts_client = ctx.session.client('sts')

        response = sts_client.assume_role(
            RoleArn = role,
            RoleSessionName = options.role_session_name
        )

        # Get the credentials from the JSON response
        access_key = response['Credentials']['AccessKeyId']
        secret_key = response['Credentials']['SecretAccessKey']
        token = response['Credentials']['SessionToken']

        # Update the session credentials by replacing the ctx.session
        new_session = boto3.Session(
            aws_access_key_id = access_key,
            aws_secret_access_key = secret_key,
            aws_session_token = token
        )
        ctx.session = new_session


def copy_url_to_clipboard(url):
    try:
        logging.info('Attempting to copy URL to clipboard... ')
        pyperclip.copy(url)
    except pyperclip.PyperclipException:
        logging.info('could not copy.')
    else:
        logging.info('successfully copied.')


def do_sso_login():

    if options.use_device_code == True:
        return do_sso_login_devicecode()
    else:
        return do_sso_login_pkce()


def do_sso_login_devicecode():
    '''
    Do the full AWS SSO login and return accessToken.
    '''

    # Create an SSO OIDC client
    sso_oidc = boto3.client('sso-oidc', region_name=options.sso_region)

    # Register the client...
    logging.info('Calling registerClient()...')
    if options.nrt == True:
        # Crude way to request non-refreshable accessToken.
        client = sso_oidc.register_client(
            clientName = 'aws-login.py',
            clientType = 'public',
            grantTypes = ['urn:ietf:params:oauth:grant-type:device_code']
        )
    else:
        client = sso_oidc.register_client(
            clientName = 'aws-login.py',
            clientType = 'public',
            grantTypes = ['urn:ietf:params:oauth:grant-type:device_code'],
            scopes = ['sso:account:access']
        )

    # Get the client ID and client secret from the response
    client_id = client['clientId']
    client_secret = client['clientSecret']

    # Start the device authorization flow and get the device code, user code, and verification URI
    logging.info('Starting device-code authorization...')
    device_code_response = sso_oidc.start_device_authorization(
        clientId = client_id,
        clientSecret = client_secret,
        startUrl = options.start_url
    )

    device_code = device_code_response['deviceCode']
    user_code = device_code_response['userCode']
    verification_uri = device_code_response['verificationUri']

    logging.info('User code (user must verify) is: %s' % user_code)
    logging.info('Device code (to pass to createToken) is: %s' % device_code)
    logging.info('Verification URI (user must access) is: %s' % verification_uri)

    url = f'{verification_uri}?user_code={user_code}'

    print(f'Your device authorization code is:\n{user_code}\n')
    print(f'Please go to {url} to authorize this device')

    if options.no_browser == False:
        print('Attempting to automatically open browser window for URL...')
        webbrowser.open_new_tab(url)
    else:
        copy_url_to_clipboard(url)

    # Poll the token endpoint until the user completes the authorization or the code expires
    logging.info('Polling on createToken()...')
    while True:
        try:
            # Create a token with the device code, client ID and client secret...
            token_response = sso_oidc.create_token(
                clientId =  client_id,
                clientSecret = client_secret,
                grantType = 'urn:ietf:params:oauth:grant-type:device_code',
                deviceCode = device_code
            )
            # If successful...
            break
        except botocore.exceptions.ClientError as e:
            # If the error is authorization pending, wait a few seconds and try again...
            if e.response['Error']['Code'] == 'AuthorizationPendingException':
                time.sleep(device_code_response.get('interval', 5))
            # If the error is expired token, exit.
            elif e.response['Error']['Code'] == 'ExpiredTokenException':
                print("The device code has expired. Please try again.")
                exit()
            # Otherwise...
            else:
                raise e

    # Get the accessToken from the response...
    accessToken = token_response['accessToken']

    if (options.use_cache == True):
        expiry = datetime.datetime.utcnow(
        ) + datetime.timedelta(seconds=token_response['expiresIn'])

        cache = {}
        cache['startUrl'] = options.start_url
        cache['region'] = options.sso_region
        cache['clientId'] = client['clientId']
        cache['clientSecret'] = client['clientSecret']
        cache['accessToken'] = token_response['accessToken']
        cache['expiresIn'] = token_response['expiresIn']
        cache['expiresAt'] = expiry.strftime('%Y-%m-%dT%H:%M:%S') + 'Z'
        if 'refreshToken' in token_response:
            cache['refreshToken'] = token_response['refreshToken']

        # Write the cache file...
        write_accesstoken_cache(cache)

    logging.info('Got accessToken: %s' % accessToken)

    return accessToken


def do_sso_login_pkce():
    '''
    Do the full AWS SSO login and return accessToken.
    '''
    import base64
    import hashlib
    import threading
    from urllib.parse import urlencode, urlparse, parse_qs
    from http.server import BaseHTTPRequestHandler, HTTPServer

    # Port for local server to listen on. (should be ephemeral, really)
    port = 8080

    # Step 1: Generate the PKCE code verifier and code challenge...
    code_verifier = base64.urlsafe_b64encode(os.urandom(32)).rstrip(b'=').decode('utf-8')
    code_challenge = base64.urlsafe_b64encode(hashlib.sha256(code_verifier.encode('utf-8')).digest()).rstrip(b'=').decode('utf-8')

    # Generate the state nonce...
    state = base64.urlsafe_b64encode(os.urandom(32)).rstrip(b'=').decode('utf-8')

    logging.info('Generated code_verifier (plaintext PW) is: %s' % code_verifier)
    logging.info('Generated code_challenge (sha256 hash) is: %s' % code_challenge)
    logging.info('Generated session state (nonce) is: %s' % state)

    # Step 2: Register the client...
    sso_oidc = boto3.client('sso-oidc', region_name=options.sso_region)

    if options.nrt == True:
        grantTypes = ['authorization_code']
    else:
        grantTypes = ['authorization_code', 'refresh_token']

    logging.info('Calling registerClient()...')
    client = sso_oidc.register_client(
        clientName = 'aws-login.py',
        clientType = 'public',
        grantTypes = grantTypes,
        issuerUrl = options.start_url,
        redirectUris = [f'http://127.0.0.1:{port}/oauth/callback'],
        scopes = ['sso:account:access']
    )

    client_id = client['clientId']
    client_secret = client['clientSecret']

    # Step 3: Generate the authorization URL...
    authorization_endpoint = f'https://oidc.{options.sso_region}.amazonaws.com/authorize'
    redirect_uri = f'http://127.0.0.1:{port}/oauth/callback'
    scopes = 'sso:account:access'

    auth_url_params = {
        'response_type': 'code',
        'client_id': client_id,
        'redirect_uri': redirect_uri,
        'state': state,
        'code_challenge_method': 'S256',
        'scopes': scopes,
        'code_challenge': code_challenge,
    }

    auth_url = f'{authorization_endpoint}?{urlencode(auth_url_params)}'
    print(f'Go to the following URL to authorize: {auth_url}')

    if options.no_browser == False:
        print('Attempting to automatically open browser window for URL...')
        webbrowser.open_new_tab(auth_url)
    else:
        copy_url_to_clipboard(auth_url)

    # Step 4: Start an HTTP server to catch the redirect and extract the authorization code...
    class RequestHandler(BaseHTTPRequestHandler):

        def log_message(self, format, *args):
            # Override this method to suppress incoming requests logged to user terminal.
            return

        def do_GET(self):
            query = urlparse(self.path).query
            params = parse_qs(query)
            logging.info('Query part of incoming request is: %s' % query)

            global authorization_code

            if 'code' in params:
                authorization_code = params['code'][0]
                logging.info('Response code: %s' % authorization_code)
                logging.info('Response state: %s' % params['state'][0])

                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'Authorization successful. You can close this window.')

            else:
                self.send_response(400)
                self.end_headers()
                self.wfile.write(b'Authorization code not found.')

            # Send shutdown to the server thread...
            threading.Thread(target=self.server.shutdown).start()

    # Start the HTTP server...
    server_address = ('', port)
    httpd = HTTPServer(server_address, RequestHandler)
    logging.info('Starting HTTP server thread...')
    server_thread = threading.Thread(target=httpd.serve_forever)
    server_thread.start()

    # Wait for the server thread to finish...
    server_thread.join()
    httpd.server_close()
    logging.info('HTTP server stopped.')

    # Step 5: Exchange the authorization code for 'accessToken'...
    logging.info('Calling createToken()...')
    token_response = sso_oidc.create_token(
        clientId = client_id,
        clientSecret = client_secret,
        grantType = 'authorization_code',
        code = authorization_code,
        redirectUri = redirect_uri,
        codeVerifier = code_verifier
    )

    accessToken = token_response['accessToken']

    if (options.use_cache == True):
        expiry = datetime.datetime.utcnow(
        ) + datetime.timedelta(seconds=token_response['expiresIn'])

        cache = {}
        cache['startUrl'] = options.start_url
        cache['region'] = options.sso_region
        cache['clientId'] = client['clientId']
        cache['clientSecret'] = client['clientSecret']
        cache['accessToken'] = token_response['accessToken']
        cache['expiresIn'] = token_response['expiresIn']
        cache['expiresAt'] = expiry.strftime('%Y-%m-%dT%H:%M:%S') + 'Z'
        if 'refreshToken' in token_response:
            cache['refreshToken'] = token_response['refreshToken']

        # Write the cache file...
        write_accesstoken_cache(cache)

    logging.info('Got accessToken: %s' % accessToken)

    return accessToken


def get_oidc_role_credentials(accessToken):
    '''
    Use a provided accessToken to get session credentials for the specified acct and SSO role.
    '''

    # Create an SSO client
    sso_client = boto3.client('sso', region_name=options.sso_region)

    # Get session credentials for an SSO role in an account
    # Now with autorefresh support.
    refresh_tried = False
    response = {}
    while True:

        try:
            response = sso_client.get_role_credentials(
                accessToken = accessToken,
                accountId = options.sso_acct_id,
                roleName = options.sso_role_name
            )

        except sso_client.exceptions.UnauthorizedException as e:
            print('Error (%s) %s' % (e.__class__.__name__, e))

            if options.refresh == 'off':
                exit(1)

            if options.accesstoken_cache == None:
                raise SystemExit('Sorry, no autorefesh available :-(')

            if refresh_tried == True:
                print('Look, we already did accessToken refresh and still we get:')
                raise SystemExit('Error: accessToken not valid: (%s) %s' % (
                    e.__class__.__name__, e))

            print('Trying auto-refresh...')
            refresh_tried = True
            try:
                accessToken = do_accesstoken_refresh()
            except Exception as ee:
                raise SystemExit('Error: accessToken refresh failed: (%s) %s' % (
                    ee.__class__.__name__, ee))

        except Exception as e:
            raise SystemExit('Error (%s) %s' % (e.__class__.__name__, e))

        else:
            break

    # Get the credentials from the JSON response
    role_credentials = response['roleCredentials']

    return role_credentials


def read_list_from_input(option_name, input_value):

    output_list = []
    payload = ''

    if input_value != None:

        if (input_value == ''):
            raise ValueError('Error: empty value passed to "%s".' % option_name)

        if input_value.startswith('file://'):
            with open(file_url_to_path(input_value), 'rt') as f:
                payload = f.read()
            if not payload.strip():
                raise ValueError('Input file "%s" is empty.' % file_url_to_path(input_value))
        else:
            payload = input_value

        try:
            # Valid JSON?
            output_list = json.loads(payload)

        except json.JSONDecodeError:
            # Must be a CSV.
            output_list = ''.join(payload.split()).split(',')

    return output_list


def read_dict_from_input(option_name, input_value):

    output_dict = {}
    payload = ''

    if input_value != None:

        if (input_value == ''):
            raise ValueError('Error: empty value passed to "%s".' % option_name)

        if input_value.startswith('file://'):
            with open(file_url_to_path(input_value), 'rt') as f:
                payload = f.read()
            if not payload.strip():
                raise ValueError('Input file "%s" is empty.' % file_url_to_path(input_value))
        else:
            payload = input_value

        try:
            # Valid JSON?
            output_dict = json.loads(payload)

        except json.JSONDecodeError:
            raise ValueError('Error: input to "%s" must be valid JSON.' % option_name)

    return output_dict


def read_accesstoken_cache():
    '''
    Read the cached data into a python dict.
    '''

    cached_data = {}

    if options.accesstoken_cache == None:
        # Use default cache.  Convert to file URL so we can process thru read_dict_from_input().
        options.accesstoken_cache = path_to_file_url(get_cache_filename())

    try:
        cached_data = read_dict_from_input('--accesstoken-cache', options.accesstoken_cache)
    except FileNotFoundError as e:
        raise SystemExit('Can\'t find the cache file, has it been created?')
    except Exception as e:
        raise SystemExit('Error (%s): cannot read cache: %s' % (
            e.__class__.__name__, e))

    if not isinstance(cached_data, dict):
        raise ValueError('Input to --accesstoken-cache must be a dict.')

    if cached_data == {}:
        raise ValueError('Input to --accesstoken-cache appears to be empty.')

    return cached_data


def get_cached_accesstoken():
    '''
    Read accessToken (and region) from the cache.
    '''

    cached_data = read_accesstoken_cache()

    try:
        cached_accessToken = cached_data['accessToken']
    except KeyError as e:
        raise SystemExit('Error (%s) %s is missing from the cache file.' % (
            e.__class__.__name__, e))

    options.sso_region = cached_data['region']

    return cached_accessToken


def do_accesstoken_refresh():
    '''
    Read refreshToken from the cache and do the refresh operation, return new accessToken.
    '''

    cached_data = read_accesstoken_cache()

    try:
        cached_data['startUrl']
        cached_data['region']
        cached_data['clientId']
        cached_data['clientSecret']
        cached_data['refreshToken']
    except KeyError as e:
        raise SystemExit('Error (%s): cannot do refresh: %s is missing from the cache file.' % (
            e.__class__.__name__, e))

    logging.info("--> Using SSO OIDC clientId: %s" % cached_data['clientId'])
    logging.info("--> Using SSO OIDC clientSecret: %s" % cached_data['clientSecret'][0:60] + '...')
    logging.info("--> Using SSO OIDC refreshToken: %s" % cached_data['refreshToken'][0:60] + '...')

    # Create an SSO OIDC client
    options.sso_region = cached_data['region']
    sso_oidc = boto3.client('sso-oidc', region_name=options.sso_region)

    # Get refreshed accessToken...
    token_response = sso_oidc.create_token(
        clientId =  cached_data['clientId'],
        clientSecret =  cached_data['clientSecret'],
        grantType = 'refresh_token',
        refreshToken = cached_data['refreshToken']
    )
    token_response.pop('ResponseMetadata')
    accessToken = token_response['accessToken']
    refreshToken = token_response['refreshToken']
    logging.info('--> The REFRESHED OIDC accessToken is: %s' % accessToken[0:60] + '...')
    logging.info('--> The REFRESHED OIDC refreshToken is: %s' % (refreshToken[0:60] + '...' if (
        refreshToken != cached_data['refreshToken']) else 'Unchanged'))

    if (options.use_cache == True):
        expiry = datetime.datetime.utcnow(
        ) + datetime.timedelta(seconds=token_response['expiresIn'])
        cache = {
            'startUrl' : cached_data['startUrl'],
            'region' : cached_data['region'],
            'clientId' : cached_data['clientId'],
            'clientSecret' : cached_data['clientSecret'],
            'accessToken' : token_response['accessToken'],
            'expiresIn' : token_response['expiresIn'],
            'expiresAt' : expiry.strftime('%Y-%m-%dT%H:%M:%S') + 'Z',
            'refreshToken' : token_response['refreshToken']
        }

        # Write the cache file...
        write_accesstoken_cache(cache)

    return accessToken


def import_accesstoken_cache():
    '''
    Read cached data from input and import it to our internal cache.
    '''

    cached_data = read_accesstoken_cache()

    try:
        cached_data['startUrl']
        cached_data['region']
        cached_data['clientId']
        cached_data['clientSecret']
        cached_data['accessToken']
    except KeyError as e:
        raise SystemExit('Error (%s) %s is missing from the cache file.' % (
            e.__class__.__name__, e))

    write_accesstoken_cache(cached_data)


def get_cache_dir():
    home_dir = Path.home()
    return home_dir / ".aws-login"


def get_cache_filename():
    return get_cache_dir() / "aws-accesstoken-cache.json"


def is_cygwin():
    return os.getenv('MSYSTEM') or os.getenv('TERM') == 'xterm'


def adjust_cygwin_filepath(path):
    if path.startswith('/tmp'):
        try:
            import subprocess
            result = subprocess.run(['mount'], capture_output=True, text=True, timeout=5)
            for line in result.stdout.splitlines():
                parts = line.split()
                if len(parts) >= 3 and parts[2] == '/tmp' and 'usertemp' in line:
                    # Replace /tmp with the source path from mount table
                    source_path = parts[0]
                    return path.replace('/tmp', source_path, 1)
        except:
            pass  # Fall back to original behavior if mount command fails
    return path


def file_url_to_path(file_url):
    parsed = urlparse(file_url)
    path = parsed.path

    # Cygwin workaround for /tmp usertemp filesystems
    if is_cygwin():
        path = adjust_cygwin_filepath(path)

    # On Windows, convert /c/Users/... to C:\Users\...
    if os.name == 'nt' and path.startswith('/') and len(path) > 1 and path[2] == '/':
        path = path[1] + ':' + path[2:]
    return Path(path)


def path_to_file_url(file_path):
    path_str = str(file_path.resolve())
    # On Windows, convert C:\Users\... to /c/Users/...
    if os.name == 'nt' and len(path_str) > 1 and path_str[1] == ':':
        path_str = '/' + path_str[0].lower() + path_str[2:].replace('\\', '/')
    else:
        path_str = path_str.replace('\\', '/')
    return f"file://{path_str}"


def make_cache_dir():
    try:
        os.makedirs(get_cache_dir(), exist_ok=True)
    except Exception as e:
        raise SystemExit('Error: cannot create cache dir: (%s)' % e.__class__.__name__)


def write_accesstoken_cache(cache):
    make_cache_dir()
    with open(get_cache_filename(), 'w', encoding='utf-8') as f:
        json.dump(cache, f, indent=4)
        f.write('\n')


def quote_if_needed(s):
    quote_char = "'"  # single-tick quotes
    return f'{quote_char}{s}{quote_char}' if ' ' in s else s


def parse_arn(arn):
    '''
    Parse an AWS IAM role Arn into its constituent bits.
    :param arn: The Arn string to parse
    :return: A dict containing the parsed fields
    '''

    parts = arn.split(':')

    if len(parts) != 6:
        raise ValueError(f'Invalid Arn string: {arn}')

    if parts[0] != 'arn':
        raise ValueError(f'Invalid Arn string: {arn}')

    role_parts = parts[5].split('/')

    if len(role_parts) != 2:
        raise ValueError(f'Invalid Arn string: {arn}')

    if role_parts[0] != 'role':
        raise ValueError(f'Invalid Arn string: {arn}')

    return {
        'partition': parts[1],
        'service': parts[2],
        'region': parts[3],
        'acct_id': parts[4],
        'role_name': role_parts[1]
    }


def determine_profile_relevance(session):
    """
    Determine profile relevance using boto3's credentials.method attribute.
    Returns: relevance status as a string
    """
    credentials = session.get_credentials()

    # credentials has a 'method' attribute that shows where they came from
    # Known attribute values:
    #   'env' - from environment variables (AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_SESSION_TOKEN)
    #   'shared-credentials-file' - from ~/.aws/credentials
    #   'config-file' - from ~/.aws/config
    #   'assume-role' - from STS AssumeRole operation
    #   'assume-role-with-web-identity' - from STS AssumeRoleWithWebIdentity
    #   'sso' - from AWS SSO/IAM Identity Center
    #   'iam-role' - from EC2 instance metadata (IAM role attached to instance)
    #   'container-role' - from ECS container credentials
    #   'custom' - from custom credential provider
    #   'explicit' - explicitly passed to Session constructor (via "access_key", "secret_key", and "token" params)
    #   'sts-assume-role' - legacy name for assume-role in some versions

    if hasattr(credentials, 'method'):
        cred_method = credentials.method
        logging.info(f"Credential method: {cred_method}")

        if cred_method == 'env':
            return "NO"
        elif cred_method in ['shared-credentials-file', 'config-file']:
            return "YES"
        elif cred_method in ['assume-role', 'assume-role-with-web-identity', 'sts-assume-role']:
            return "NO"
        elif cred_method == 'sso':
            return "YES"  # SSO credentials are tied to the profile configuration
        elif cred_method in ['iam-role', 'container-role']:
            return "NO"  # Instance/container role overrides profile
        elif cred_method == 'explicit':
            return "NO"  # Explicitly passed credentials override profile
        else:
            # Unknown method, be conservative
            return "MAYBE"

    # No method attribute (shouldn't happen with modern boto3)
    return "MAYBE"


def determine_region_relevance(session, options):
    """
    Determine region relevance using AWS CLI's approach.
    Returns: relevance status as a string
    """

    # Case 1: Explicit --region option (highest priority)
    if options.region:
        return "YES"

    # Case 2: Environment variable (AWS_REGION takes precedence over AWS_DEFAULT_REGION)
    if os.environ.get('AWS_REGION') or os.environ.get('AWS_DEFAULT_REGION'):
        return "YES"

    # Case 3: Check if region exists in session
    if session.region_name:
        # If we got here, it must be from config file
        # (since we already ruled out env vars and explicit option)
        # boto3 has already resolved the region from ~/.aws/config
        return "YES"

    # Case 4: No region set
    return "NO"


# --------------------------------------------------------------------------------------------------
# Build AWS context including boto3 session...
# --------------------------------------------------------------------------------------------------
class AWSContextManager:
    def __init__(self, aws_profile, region_name, access_key, secret_key, token):
        self.aws_profile = aws_profile
        self.region_name = region_name
        self.access_key = access_key
        self.secret_key = secret_key
        self.token = token

    def __enter__(self):
        self.session = boto3.Session(profile_name=self.aws_profile,
                                     region_name=self.region_name,
                                     aws_access_key_id=self.access_key,
                                     aws_secret_access_key=self.secret_key,
                                     aws_session_token=self.token)
        return self

    def __exit__(self, exc_type, exc_value, exc_tb):
        pass



# --------------------------------------------------------------------------------------------------
# Run...
# --------------------------------------------------------------------------------------------------
def run():

    cmds_usage = '''\nAvailable commands:
    console
    dumpcreds
    runas
    getcallerid
    dumpconfig
    importcache
    '''.rstrip()

    usage = 'usage: %prog command [options]\n   ex: %prog console --profile "mySessionProfile"\n'
    parser = OptionParser(usage + cmds_usage)
    global options

    parser.add_option('--profile', dest='aws_profile', default=None,
                      help='AWS profile to use')
    parser.add_option('--assume-roles', dest='assume_roles', default=None,
                      help='Chained list of role Arns to assume')
    parser.add_option('--role-session-name', dest='role_session_name', default='aws-login',
                      help='RoleSessionName for --assume-role operations')
    parser.add_option('--get-session-token', dest='get_session_token', default=False,
                      action='store_true',
                      help='Get session credentials from static credentials')
    parser.add_option('--get-federation-token', dest='get_federation_token', default=False,
                      action='store_true',
                      help='Get federated credentials from static credentials')
    parser.add_option('--start-url', dest='start_url', default=None,
                      help='AWS SSO Start URL')
    parser.add_option('--sso-region', dest='sso_region', default='us-east-1',
                      help='AWS IdC instance region')
    parser.add_option('--sso-session-name', dest='sso_session_name', default='my-sso',
                      help='The sso_session identifier to use in your config file')
    parser.add_option('--sso-access-token', dest='sso_access_token', default=None,
                      help='Use the provided accessToken in lieu of new SSO login')
    parser.add_option('--sso-acct-id', dest='sso_acct_id', default=None,
                      help='Account ID for the SSO role to assume')
    parser.add_option('--sso-role-name', dest='sso_role_name', default=None,
                      help='The SSO role (permission set) to')
    parser.add_option('--target-arn-profiles', dest='target_arn_profiles', default=None,
                      help='List of target Arns for "assume role" profile entries (dumpconfig only)')
    parser.add_option('--no-browser', dest='no_browser', default=False,
                      action='store_true',
                      help='Do not attempt to open browser')
    parser.add_option('--use-device-code', dest='use_device_code', default=False,
                      action='store_true',
                      help='Use device code authorization grant instead of PKCE')
    parser.add_option('--outform', dest='outform', default='linux',
                      help='Format to dumpcreds: linux,mac,windows,powershell (default: linux)')
    parser.add_option('--refresh', dest='refresh', default='auto',
                      help='OIDC accessToken refresh: on,off,auto (default: auto)')
    parser.add_option('--use-cache', dest='use_cache', default=False,
                      action='store_true',
                      help='Enable accessToken caching and autorefresh')
    parser.add_option('--accesstoken-cache', dest='accesstoken_cache', default=None,
                      help='Use the provided accessToken cache file instead of the default file')
    parser.add_option('--nrt', dest='nrt', default=False,
                      action='store_true',
                      help='Request non-refreshable accessToken type (no scopes)')
    parser.add_option('-c', '--command', dest='command', default=None,
                      help='Command to execute for runas')
    parser.add_option('--region', dest='region', default=None,
                      help='AWS region for runas or dumpconfig')
    parser.add_option('--credential-helper', dest='credential_helper', default=False,
                      action='store_true',
                      help='With dumpcreds, give output for use with AWS "credential_process"')

    (options, args) = parser.parse_args()

    def need_accesstoken_cache():
        if options.accesstoken_cache == None:
            print('No cache file specified; use --accesstoken-cache.')
            exit(1)

    def need_command():
        if options.command == None:
            print('No command specified; use --command.')
            exit(1)

    operation = None

    if len(args) > 0:
        op = args[0].lower()
        if op == 'console':
            operation = op
        elif op == 'dumpcreds':
            operation = op
        elif op == 'getcallerid':
            operation = op
        elif op == 'runas':
            need_command()
            operation = op
        elif op == 'dumpconfig':
            operation = op
        elif op == 'importcache':
            need_accesstoken_cache()
            operation = op
        else:
            print('Unknown command: %s\n' % op)

    if operation == None:
        parser.print_help()
        exit(1)


    # ----------------------------------------------------------------------------------------------
    # Check input options...
    # ----------------------------------------------------------------------------------------------
    if (options.sso_acct_id != None and options.sso_role_name == None):
        raise ValueError('Option --sso-acct-id is of no use without --sso-role-name.')

    elif (options.sso_role_name != None and options.sso_acct_id == None):
        raise ValueError('Option --sso-role-name is of no use without --sso-acct-id.')

    elif (options.sso_role_name != None and options.sso_acct_id != None):
        if (options.start_url == None and options.sso_access_token == None and
                options.use_cache == False and options.accesstoken_cache == None):
            raise ValueError(
                'Options --sso-acct-id and --sso-role-name need --start_url or valid accessToken.')

    if (operation != 'dumpconfig' and options.target_arn_profiles != None):
        raise ValueError('Option --target-arn-profiles is relevant only for "dumpconfig".')

    if (options.refresh != 'auto' and
            options.accesstoken_cache == None and options.use_cache == False):
        raise ValueError('Option --refresh only usable with --use-cache or --accesstoken-cache.')

    if (options.sso_access_token != None and options.accesstoken_cache != None):
        raise ValueError('Options --sso-access-token and --accesstoken-cache are mutually exclusive.')

    if (options.sso_access_token != None and options.use_cache == True):
        raise ValueError('Options --sso-access-token and --use-cache are mutually exclusive.')

    if (options.use_cache == True and options.accesstoken_cache != None):
        raise ValueError('Options --use-cache and --accesstoken-cache are mutually exclusive.')

    try:
        refresh_value = options.refresh.lower()

        if refresh_value == 'auto':
            options.refresh = 'auto'
        elif refresh_value in ('off', 'false'):
            options.refresh = 'off'
        elif refresh_value in ('on', 'true', 'force'):
            options.refresh = 'force'
        else:
            raise ValueError('Invalid value "%s" for --refresh.' % options.refresh)

    except ValueError as e:
        raise e


    # ----------------------------------------------------------------------------------------------
    # Determine if we need to fetch new accessToken by checking input options...
    # - User provides --start-url, do full SSO login.
    # - User provides --sso-access-token, use provided token.
    # - User provides --accesstoken-cache, read token from specified cache file.
    # - User provides --use-cache, read token from default cache file.
    # ----------------------------------------------------------------------------------------------
    # User provides start url, do full SSO login.
    if (options.start_url != None and
        options.sso_access_token == None and
        options.accesstoken_cache == None):

        # Exception is dumpconfig, where --start-url + --use-cache means "read cache".
        if (operation == 'dumpconfig' and options.use_cache == True):

            if options.refresh == "force":
                options.sso_access_token = do_accesstoken_refresh()
            else:
                options.sso_access_token = get_cached_accesstoken()

        else:
            if (options.sso_region == None):
                raise ValueError('Must provide --sso-region with --start-url.')

            options.sso_access_token = do_sso_login()

    # User provides accessToken, skip SSO login and use that.
    elif (options.sso_access_token != None):

        # accessToken already stored in options.
        pass

    # User requests to read cache file, so use accessToken from the file.
    elif (options.accesstoken_cache != None or options.use_cache == True):

        if options.refresh == "force":
            options.sso_access_token = do_accesstoken_refresh()
        else:
            options.sso_access_token = get_cached_accesstoken()


    # ----------------------------------------------------------------------------------------------
    # At this point we MAY have new accessToken from one of above.  Now check the operation...
    # - For console, dumpcreds, getcallerid, if we have accessToken, do get_role_credentials()
    # - For dumpconfig, if we don't have accessToken, quit.
    # ----------------------------------------------------------------------------------------------
    # If we get new role credentials they will be filled here.
    role_credentials = {
        'accessKeyId': None,
        'secretAccessKey': None,
        'sessionToken': None
    }

    if operation in ('console', 'dumpcreds', 'getcallerid', 'runas'):

        if (options.sso_access_token != None):
            if (options.sso_acct_id == None or
                options.sso_role_name == None):
                raise ValueError(
                    'Must provide --sso-acct-id and --sso-role-name to get creds with accessToken.')

            role_credentials = get_oidc_role_credentials(options.sso_access_token)

    elif (operation == 'dumpconfig'):

        if (options.sso_access_token == None):
            raise ValueError('Need an OIDC accessToken to proceed with "dumpconfig".')


    # If AWS_DEFAULT_REGION is not set and AWS_REGION is, use the value of the latter.
    if 'AWS_DEFAULT_REGION' not in os.environ and 'AWS_REGION' in os.environ:
        os.environ['AWS_DEFAULT_REGION'] = os.environ['AWS_REGION']

    # ----------------------------------------------------------------------------------------------
    # Ops start here...
    # ----------------------------------------------------------------------------------------------
    with AWSContextManager(options.aws_profile,
                           options.region,
                           role_credentials['accessKeyId'],
                           role_credentials['secretAccessKey'],
                           role_credentials['sessionToken']
                           ) as ctx:

        # If the user opts for get-session-token, do that next
        if (options.get_session_token == True):
            get_session_token(ctx)

        # If the user opts for get-federation-token, do that next
        if (options.get_federation_token == True):
            get_federation_token(ctx)

        # If the user opts for assume-roles, do that next
        if (options.assume_roles != None):
            assume_roles(ctx)


        if operation == 'console':

            # Using whatever creds are in ctx.session, build the URL to open the console.
            url = construct_federated_url(ctx)

            print(f"Your console signin URL is: {url}")

            copy_url_to_clipboard(url)

            if options.no_browser == False:
                print('Attempting to automatically open browser window for URL...')
                webbrowser.open_new_tab(url)


        elif operation == 'dumpcreds':

            # Using whatever creds are in ctx.session, extract them so we can print.
            credentials = ctx.session.get_credentials()

            # If invoked as --credential-helper, output in the required format and exit.
            if options.credential_helper == True:

                dumpcreds = {}

                dumpcreds['Version'] = 1
                dumpcreds['AccessKeyId'] = credentials.access_key
                dumpcreds['SecretAccessKey'] = credentials.secret_key
                dumpcreds['SessionToken'] = credentials.token

                print(json.dumps(dumpcreds, indent=4, sort_keys=False, default=str))

            # Else give the human-readable output.
            else:

                dumpcreds = ''

                if str.lower(options.outform) == 'windows':
                    dumpcreds = (f'SET AWS_ACCESS_KEY_ID={credentials.access_key}\n' +
                                f'SET AWS_SECRET_ACCESS_KEY={credentials.secret_key}\n' +
                                f'SET AWS_SESSION_TOKEN={credentials.token}')
                elif str.lower(options.outform) == 'powershell':
                    dumpcreds = (f'$Env:AWS_ACCESS_KEY_ID={credentials.access_key}\n' +
                                f'$Env:AWS_SECRET_ACCESS_KEY={credentials.secret_key}\n' +
                                f'$Env:AWS_SESSION_TOKEN={credentials.token}')
                else:
                    dumpcreds = (f'export AWS_ACCESS_KEY_ID={credentials.access_key}\n' +
                                f'export AWS_SECRET_ACCESS_KEY={credentials.secret_key}\n' +
                                f'export AWS_SESSION_TOKEN={credentials.token}')

                print("# Your session credentials are...\n" + dumpcreds)

                copy_url_to_clipboard(dumpcreds)


        elif operation == 'getcallerid':

            # Determine profile and region relevance
            profile_relevant = determine_profile_relevance(ctx.session)
            region_relevant = determine_region_relevance(ctx.session, options)

            print('Your currently selected profile and region is "%s" (%s) in "%s" (%s)' % (
                ctx.session.profile_name, profile_relevant,
                ctx.session.region_name, region_relevant))

            # Using whatever creds are in ctx.session, display the caller identity.
            sts_client = ctx.session.client('sts')

            response = sts_client.get_caller_identity()

            response.pop('ResponseMetadata')
            print(json.dumps(response, indent=4, sort_keys=False, default=str))


        elif operation == 'runas':

            # Copy the current envionment.
            env = os.environ.copy()

            # Using whatever creds are in ctx.session, export them to the shell.
            credentials = ctx.session.get_credentials()

            env_var_set = [{'AWS_ACCESS_KEY_ID': credentials.access_key},
                           {'AWS_SECRET_ACCESS_KEY': credentials.secret_key},
                           {'AWS_SESSION_TOKEN': credentials.token}]

            for pair in env_var_set:
                env.update(pair)

            # If not set, the command will use whatever region is set in current env.
            if options.region != None:
                env.update({'AWS_REGION': options.region})

            command = options.command

            result = subprocess.run(command, shell=True, env=env)

            print('Return code: %s' % result.returncode)


        elif operation == 'importcache':
            import_accesstoken_cache()


        # ------------------------------------------------------------------------------------------
        # Generate a user's AWS config file for SSO login through Identity Center.
        #
        #  The program will open a browser window for you to SSO login.  Afterward, close the tab and hit
        #  return.  The program will build your config and output it to stdout.  To use, add the snip
        #  to your ".aws/config" file.
        # ------------------------------------------------------------------------------------------
        elif operation == 'dumpconfig':

            accessToken = options.sso_access_token
            ssoSessionName = options.sso_session_name
            startURL = options.start_url

            # Create an SSO client
            sso_client = ctx.session.client('sso', region_name=options.sso_region)

            # To add autorefresh support we do a "dummy" operation here...
            refresh_tried = False
            while True:

                try:
                    response = sso_client.list_accounts(
                        accessToken = accessToken,
                        maxResults = 1,
                    )

                except sso_client.exceptions.UnauthorizedException as e:
                    print('Error (%s) %s' % (e.__class__.__name__, e))

                    if options.refresh == 'off':
                        exit(1)

                    if options.accesstoken_cache == None:
                        raise SystemExit('Sorry, no autorefesh available :-(')

                    if refresh_tried == True:
                        print('Look, we already did accessToken refresh and still we get:')
                        raise SystemExit('Error: accessToken not valid: (%s) %s' % (
                            e.__class__.__name__, e))

                    print('Trying auto-refresh...')
                    refresh_tried = True
                    try:
                        accessToken = do_accesstoken_refresh()
                    except Exception as ee:
                        raise SystemExit('Error: accessToken refresh failed: (%s) %s' % (
                            ee.__class__.__name__, ee))

                except Exception as e:
                    raise SystemExit('Error (%s) %s' % (e.__class__.__name__, e))

                else:
                    break


            print('======== ADD THE FOLLOWING TO YOUR .aws/config FILE ========')

            # Create the IdC portal entry...
            print('')
            print('# This is the Identity Center portal entry')
            print('[sso-session %s]' % ssoSessionName)
            print('sso_region = %s' % options.sso_region)
            print(('sso_start_url = %s' % startURL) if (startURL != None)
                  else '# sso_start_url = https://YOUR.START.URL.HERE')
            print('sso_registration_scopes = sso:account:access')
            print('')

            # Build a dict keyed by "profile_name", where each value is a tuple like (accountId, roleName, region).
            sso_profiles = {}

            paginator = sso_client.get_paginator('list_accounts')
            for page in paginator.paginate(accessToken = accessToken):

                for acct in page['accountList']:

                    paginator = sso_client.get_paginator('list_account_roles')
                    for page in paginator.paginate(
                        accessToken = accessToken,
                        accountId = acct['accountId']
                    ):
                        for role in page['roleList']:

                            profile_name = '%s-%s' % (acct['accountName'], role['roleName'])
                            profile_name = quote_if_needed(profile_name)

                            sso_profiles.setdefault(
                                profile_name, (acct['accountId'], role['roleName'], options.sso_region))

            # Dump all profile entries...
            for k, v in sorted(sso_profiles.items()):
                (accountId, roleName, region) = v
                print('[profile %s]' % k)
                print('sso_session = %s' % ssoSessionName)
                print('sso_account_id = %s' % accountId)
                print('sso_role_name = %s' % roleName)
                if options.region != None:
                    print('region = %s' % options.region)
                else:
                    print('# region = %s' % options.sso_region)
                print('')

            # Generate additional profile entries for "assume role" targets, if provided...
            for profile in read_list_from_input('--target-arn-profiles', options.target_arn_profiles):

                match_found = False

                try:
                    # Check for required fields in the input data.
                    profile['SourceAccountID']
                    profile['SourceRoleName']
                    profile['TargetArn']
                except KeyError as e:
                    raise SystemExit(
                        'Error (%s): cannot create --target-arn-profiles: %s is missing from the profile entry.' % (
                            e.__class__.__name__, e))

                # Scan the list of SSO profiles to see if we have a matching source profile.
                for k, v in sorted(sso_profiles.items()):
                    (accountId, roleName, region) = v

                    if (profile['SourceAccountID'], profile['SourceRoleName']) == (accountId, roleName):

                        arn = parse_arn(profile['TargetArn'])

                        if 'TargetAccountName' in profile and profile['TargetAccountName'] not in (''):
                            profile_name = '%s-%s' % (profile['TargetAccountName'], arn['role_name'])
                        else:
                            profile_name = '%s-%s' % (arn['acct_id'], arn['role_name'])

                        print('[profile %s]' % quote_if_needed(profile_name))
                        print('source_profile = %s' % k)
                        print('role_arn = %s' % profile['TargetArn'])
                        print('role_session_name = %s' % options.role_session_name)

                        if 'Region' in profile and profile['Region'] not in ('', []):
                            print('region = %s' % profile['Region'])
                        elif options.region != None:
                            print('region = %s' % options.region)
                        else:
                            print('# region = %s' % options.sso_region)

                        print('sso_session = %s' % ssoSessionName)
                        print('')

                        match_found = True

                        break

                # Return error if no source profile found for this target.
                if not match_found:
                    raise SystemExit('No matching SSO profile "%s" in "%s" for target: %s' % (
                        profile['SourceRoleName'], profile['SourceAccountID'], profile['TargetArn']))



# --------------------------------------------------------------------------------------------------
# Main...
# --------------------------------------------------------------------------------------------------
def main():
    rc = 0

    try:
        # Get loglevel from environment
        try:
            LOGLEVEL = os.environ.get('LOGLEVEL').upper()
        except AttributeError as e:
            LOGLEVEL = 'CRITICAL'

        logging.basicConfig(level=LOGLEVEL)

        rc = run()

    except KeyboardInterrupt:
        print('Killed by keyboard interrupt.')
        try:
            sys.exit(130)
        except SystemExit:
            os._exit(130)

    except Exception as e:
        print('Error (%s) %s' % (e.__class__.__name__, e))
        rc = 1
        exit(rc)

    return(rc)



if __name__ == '__main__':
    sys.exit(main())
