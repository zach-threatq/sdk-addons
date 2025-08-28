import sys

from threatqsdk import Threatq

# Non-relative import. When used in a package, this should be relative (prefixed by a dot).
from threatq_object import ThreatQObject, ThreatQAttribute, ThreatQSource, ThreatQDescription

# Set these fields
threatq_host = "https://xyz.threatq.online"
threatq_clientid = ""
threatq_username = ""
threatq_password = ""

if not threatq_host or not threatq_clientid or not threatq_username or not threatq_password:
    print("ERROR: Missing setup information.")
    sys.exit()

# Connect to the ThreatQ API
tq = Threatq(
    threatq_host, {"clientid": threatq_clientid, "auth": {"email": threatq_username, "password": threatq_password}}
)
if tq:
    print("Connected to ThreatQ.")

# Create a source with the TLP of amber
main_source = ThreatQSource('ThreatQ Integration', tlp='amber')

# Create an attribute that indicates that we want to share the object
# TLP green means it's OK to share
share_attribute = ThreatQAttribute('Share', 'Yes', sources=main_source, tlp='green')

# Create objects
malware = ThreatQObject(tq, 'malware')
ttp = ThreatQObject(tq, 'ttp')

# Set value for malware
malware.set_name('Trickbot')
malware.add_source(main_source)
malware.add_description(ThreatQDescription('This is a description of Trickbot', main_source))

# You can add "simple" attributes by passing simple parameters
malware.add_attribute('Malicious', 'Yes', sources='ThreatQ Integration', tlp='amber')

# Or you can add more complex attributes via the ThreatQAttribute object
malware.add_attribute(share_attribute)

# Set value for TTP
ttp.set_name('RAT')
ttp.add_source(main_source)
ttp.add_attribute('Name', 'NanoCore')
ttp.add_comment('This is some really nasty stuff')

# We can re-use the share attribute variable here in the TTP
ttp.add_attribute(share_attribute)

# Relate them to each other
malware.relate_object(ttp)
ttp.relate_object(malware)

# Apply relationships by reuploading (since we need IDs to relate)
result = ThreatQObject.bulk_upload_all(tq, [malware], raise_errors=True)
