#!@PYTHON@ -tt

import sys
import pycurl
import io
import json
import logging
import atexit
import re

sys.path.append("@FENCEAGENTSLIBDIR@")
from fencing import all_opt, atexit_handler, check_input, process_input, show_docs, fence_action, fail, run_delay, EC_STATUS

state = {
	 "ACTIVE": "on",
	 "SHUTOFF": "off",
	 "HARD_REBOOT": "on",
	 "SOFT_REBOOT": "on",
	 "ERROR": "unknown"
}

def get_token(options):
	conn = None
	try:
		if options["--token"] == "identity_token":
			# get the token from the metadata service, optionally using a trusted profile
			header = [
				"Accept: application/json",
				"Content-Type: application/json",
				"Metadata-Flavor: ibm",
			]
			conn = connect(options, "https://api.metadata.power-iaas.cloud.ibm.com/", header)
			# the metadata service must not be reached through the proxy
			conn.setopt(pycurl.PROXY, "")
			if options["--verbose-level"] > 1:
				conn.setopt(pycurl.VERBOSE, 1)

			command = "identity/v1/token"
			data = json.dumps({"expires_in": 300})
			res = send_command(conn, command, "PUT", data, printResult=False)
			identity_token = res["access_token"]

			command = "identity/v1/iam_tokens"
			profile = options["--profile"]
			if profile:
				match = re.match(r"^(name|id|crn):(.*)$", profile)
				if match:
					key, value = match.groups()
				else:
					key, value = "name", profile
				data = json.dumps({"trusted_profile": {key: value}})
			else:
				data = None
			header.append(f"Authorization: Bearer {identity_token}")
			conn.setopt(pycurl.HTTPHEADER, header)
			res = send_command(conn, command, "POST", data, printResult=False)
		else:
			# get the token from the IAM service using an API key
			# setup correct URL
			base_url = "https://private.iam.cloud.ibm.com/" if options["--api-type"] == "private" else "https://iam.cloud.ibm.com/"
			conn = connect(options, base_url, [
				"Content-type: application/x-www-form-urlencoded",
				"Accept: application/json",
				"User-Agent: curl",
			])
			if options["--verbose-level"] > 1:
				conn.setopt(pycurl.VERBOSE, 1)

			if options["--token"][0] == "@":
				key_file = options["--token"][1:]
				try:
					# read the API key from a file
					with open(key_file, "r") as f:
						try:
							keys = json.loads(f.read())
							# data seems to be in json format
							# return the value of the item with the key 'Apikey'
							api_key = keys.get("Apikey", "")
							if not api_key:
								# backward compatibility: former key name was 'apikey'
								api_key = keys.get("apikey", "")
						# data is text, return as is
						except ValueError:
							f.seek(0)
							api_key = f.read().strip()
				except FileNotFoundError:
					logging.debug("Failed: Cannot open file {}".format(key_file))
					return "TOKEN_IS_MISSING_OR_WRONG"
			else:
				api_key = options["--token"]
			command = "identity/token"
			action = "grant_type=urn%3Aibm%3Aparams%3Aoauth%3Agrant-type%3Aapikey&apikey={}".format(api_key)
			res = send_command(conn, command, "POST", action, printResult=False)
	except Exception as e:
		logging.debug("Failed: {}".format(e))
		return "TOKEN_IS_MISSING_OR_WRONG"
	finally:
		if conn:
			disconnect(conn)
	return res["access_token"]

def get_list(conn, options):
	outlets = {}

	try:
		command = "cloud-instances/{}/pvm-instances".format(options["--instance"])
		res = send_command(conn, command)
	except Exception as e:
		logging.debug("Failed: {}".format(e))
		return outlets

	for r in res["pvmInstances"]:
		if options["--verbose-level"] > 1:
			logging.debug(json.dumps(r, indent=2))
		outlets[r["pvmInstanceID"]] = (r["serverName"], state.get(r["status"], "unknown"))

	return outlets

def get_power_status(conn, options):
	outlets = {}
	logging.debug("Info: getting power status for LPAR " + options["--plug"] + " instance " + options["--instance"])
	try:
		command = "cloud-instances/{}/pvm-instances/{}".format(
			    options["--instance"], options["--plug"])
		res = send_command(conn, command)
		outlets[res["pvmInstanceID"]] = (res["serverName"], state[res["status"]])
		if options["--verbose-level"] > 1:
			logging.debug(json.dumps(res, indent=2))
		result = outlets[options["--plug"]][1]
		logging.debug("Info: Status: {}".format(result))
	except KeyError as e:
		try:
			result = get_list(conn, options)[options["--plug"]][1]
		except KeyError as ex:
			logging.debug("Failed: Unable to get status for {}".format(ex))
			fail(EC_STATUS)

	return result

def set_power_status(conn, options):
	action = {
		"on" :  '{"action" : "start"}',
		"off" : '{"action" : "immediate-shutdown"}',
	}[options["--action"]]

	logging.debug("Info: set power status to " + options["--action"] + " for LPAR " + options["--plug"] + " instance " + options["--instance"])
	try:
		send_command(conn, "cloud-instances/{}/pvm-instances/{}/action".format(
			    options["--instance"], options["--plug"]), "POST", action)
	except Exception as e:
		logging.debug("Failed: Unable to set power to {} for {}".format(options["--action"], e))
		fail(EC_STATUS)

def reboot_cycle(conn, options):
	action = {
		"reboot" :  '{"action" : "hard-reboot"}',
	}[options["--action"]]

	logging.debug("Info: start reboot cycle with action " + options["--action"] + " for LPAR " + options["--plug"] + " instance " + options["--instance"])
	try:
		send_command(conn, "cloud-instances/{}/pvm-instances/{}/action".format(
				options["--instance"], options["--plug"]), "POST", action)
	except Exception as e:
		result = get_power_status(conn, options)
		logging.debug("Info: Status {}".format(result))
		if result == "off":
			return True
		else:
			logging.debug("Failed: Unable to cycle with {} for {}".format(options["--action"], e))
			fail(EC_STATUS)
	return True

def connect(opt, base_url, header):
	conn = pycurl.Curl()

	conn.base_url = base_url

	if opt["--verbose-level"] < 3:
		conn.setopt(pycurl.VERBOSE, 0)

	conn.setopt(pycurl.CONNECTTIMEOUT,int(opt["--shell-timeout"]))
	conn.setopt(pycurl.TIMEOUT, int(opt["--shell-timeout"]))
	conn.setopt(pycurl.SSL_VERIFYPEER, 1)
	conn.setopt(pycurl.SSL_VERIFYHOST, 2)
	conn.setopt(pycurl.PROXY, "{}".format(opt["--proxy"]))

	conn.setopt(pycurl.HTTPHEADER, header)

	return conn

def connect_powervs(opt, token):
	## setup correct URL
	base_url = "https://" + opt["--region"] + ".power-iaas.cloud.ibm.com/pcloud/v1/"
	if opt["--api-type"] == "private":
		base_url = "https://private." + opt["--region"] + ".power-iaas.cloud.ibm.com/pcloud/v1/"

	# set auth token for later requests
	return connect(opt, base_url, [
		"Content-Type: application/json",
		"Authorization: Bearer {}".format(token),
		"CRN: {}".format(opt["--crn"]),
		"User-Agent: curl",
	])

def disconnect(conn):
	conn.close()

def send_command(conn, command, method="GET", action=None, printResult=True):
	url = conn.base_url + command

	conn.setopt(pycurl.URL, url.encode("ascii"))

	web_buffer = io.BytesIO()
	conn.setopt(pycurl.WRITEDATA, web_buffer)

	if method == "GET":
		conn.setopt(pycurl.POST, 0)
	if method == "PUT":
		conn.setopt(pycurl.CUSTOMREQUEST, "PUT")
	if method == "POST":
		conn.setopt(pycurl.CUSTOMREQUEST, None)
		conn.setopt(pycurl.POST, 1)
		if action is None:
			conn.setopt(pycurl.POSTFIELDS, "")
			conn.setopt(pycurl.POSTFIELDSIZE, 0)
	if method == "DELETE":
		conn.setopt(pycurl.CUSTOMREQUEST, "DELETE")

	if action is not None:
		conn.setopt(pycurl.POSTFIELDS, action)

	try:
		conn.perform()
	except Exception as e:
		logging.error("send_command(): {}".format(e))
		raise(e)

	rc = conn.getinfo(pycurl.HTTP_CODE)
	result = web_buffer.getvalue().decode("UTF-8")

	web_buffer.close()

	if rc not in (200, 201):
		raise Exception("{}: {}".format(rc, result) if result else "Remote returned {} for request to {}".format(rc, url))
	result = json.loads(result) if result else None

	logging.debug("url: {}".format(url))
	logging.debug("method: {}".format(method))
	logging.debug("response code: {}".format(rc))
	if printResult:
		logging.debug("result: {}\n".format(result))

	return result

def define_new_opts():
	all_opt["token"] = {
		"getopt" : ":",
		"longopt" : "token",
		"help" : "--token=[token]                API Token, token file path prefixed with @, or use metadata service ('identity_token')",
		"required" : "0",
		"shortdesc" : "API Token",
		"default" : "identity_token",
		"order" : 0
	}
	all_opt["crn"] = {
		"getopt" : ":",
		"longopt" : "crn",
		"help" : "--crn=[crn]                    CRN",
		"required" : "1",
		"shortdesc" : "CRN",
		"order" : 0
	}
	all_opt["instance"] = {
		"getopt" : ":",
		"longopt" : "instance",
		"help" : "--instance=[instance]          PowerVS Instance",
		"required" : "1",
		"shortdesc" : "PowerVS Instance",
		"order" : 0
	}
	all_opt["region"] = {
		"getopt" : ":",
		"longopt" : "region",
		"help" : "--region=[region]              Region",
		"required" : "1",
		"shortdesc" : "Region",
		"order" : 0
	}
	all_opt["api-type"] = {
		"getopt" : ":",
		"longopt" : "api-type",
		"help" : "--api-type=[private|public]          API-type: 'private' (default) or 'public'",
		"required" : "0",
		"shortdesc" : "API-type (private|public)",
		"default" : "private",
		"order" : 0
	}
	all_opt["proxy"] = {
		"getopt" : ":",
		"longopt" : "proxy",
		"help" : "--proxy=[http://<URL>:<PORT>]          Proxy: 'http://<URL>:<PORT>'",
		"required" : "0",
		"shortdesc" : "Network proxy",
		"order" : 0
	}
	all_opt["profile"] = {
		"getopt" : ":",
		"longopt" : "profile",
		"help" : "--profile=[name:<profile_name>|id:<profile_id>]          Name or ID of the trusted profile",
		"required" : "0",
		"shortdesc" : "trusted profile",
		"order" : 0
	}


def main():
	device_opt = [
		"token",
		"crn",
		"instance",
		"region",
		"api-type",
		"proxy",
		"profile",
		"port",
		"no_password",
		"method",
	]

	atexit.register(atexit_handler)
	define_new_opts()

	all_opt["shell_timeout"]["default"] = "500"
	all_opt["power_timeout"]["default"] = "120"
	all_opt["power_wait"]["default"] = "15"
	all_opt["stonith_status_sleep"]["default"] = "10"
	all_opt["proxy"]["default"] = ""
	all_opt["profile"]["default"] = ""
	all_opt["token"]["default"] = "identity_token"

	options = check_input(device_opt, process_input(device_opt))

	docs = {}
	docs["shortdesc"] = "Fence agent for IBM PowerVS"
	docs["longdesc"] = """fence_ibm_powervs is a power fencing agent for \
IBM Power Virtual Server (IBM PowerVS) to fence virtual server instances."""
	docs["vendorurl"] = "https://www.ibm.com"
	show_docs(options, docs)

	####
	## Fence operations
	####
	run_delay(options)

	token = get_token(options)

	conn = connect_powervs(options, token)
	atexit.register(disconnect, conn)

	result = fence_action(conn, options, set_power_status, get_power_status, get_list, reboot_cycle)

	sys.exit(result)

if __name__ == "__main__":
	main()
