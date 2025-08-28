from __future__ import absolute_import, division, print_function

import logging
import types

from random import randint
from time import sleep

from threatqsdk import Indicator, Event, Adversary
from itertools import chain
from typing import overload, Union, List, Optional, Dict, Any

logger = logging.getLogger(__name__)
logger.setLevel(logging.DEBUG)

VERSION = '1.6.0'


# Create an enum class for ThreatQ Object Types
# It will just be a mappping to the proper API names (strings)
class ObjectType:
    # Not including Files/Attachments because we can't bulk upload.
    INDICATOR = 'indicators'
    ADVERSARY = 'adversaries'
    EVENT = 'events'
    SIGNATURE = 'signatures'
    MALWARE = 'malware'
    CAMPAIGN = 'campaign'
    COURSE_OF_ACTION = 'course_of_action'
    EXPLOIT_TARGET = 'exploit_target'
    IDENTITIES = 'identities'
    ATTACK_PATTERN = 'attack_pattern'
    INTRUSION_SET = 'intrusion_set'
    REPORT = 'report'
    TTP = 'ttp'
    VULNERABILITY = 'vulnerability'
    TOOL = 'tool'
    ASSET = 'asset'

    # Non-standard but common custom object types
    COMPROMISED_ACCOUNT = 'account'
    COMPROMISED_CARD = 'card'
    CORPORATE_EMAIL = 'corporate_email'
    INTEL_REQUIREMENT = 'intel_requirement'
    ENTITY = 'entity'

    @staticmethod
    def get_all():
        """
        Get all object types as a list
        """

        # Return a dynamic list of all object types
        return [
            getattr(ObjectType, attr) for attr in dir(ObjectType)
            if not attr.startswith('_') and not callable(getattr(ObjectType, attr))
        ]


class ThreatQSource(object):

    def __init__(self, name, tlp=None):
        """
        An encapsulation of a ThreatQ source
        """

        self.name = name
        self.tlp = TLP.parse_tlp(tlp)

    @staticmethod
    def make_source_list(sources):
        """
        Parses sources from an "any" variable
        """

        new_sources = []
        if isinstance(sources, str):
            for src in sources.split(','):  # Support comma separated sources
                new_sources.append(ThreatQSource(src))
        elif isinstance(sources, list):
            for src in sources:
                new_sources.extend(ThreatQSource.make_source_list(src))
        elif isinstance(sources, dict) and 'name' in sources:
            tlp = sources.get('tlp', sources.get('tlp_id'))
            new_sources.append(ThreatQSource(sources['name'], tlp=tlp))
        elif isinstance(sources, ThreatQSource) and sources.name:
            new_sources.append(sources)

        return new_sources

    @staticmethod
    def merge_sources(source_list):
        """
        Merge sources with the same name together.
        This is so we can apply TLPs by hierarchy.
        """

        new_sources = []
        for i in source_list:

            # Find a match
            found = None
            for j in new_sources:
                if i.name == j.name:
                    found = j
                    break

            # If there is no match, add the source
            if not found:
                new_sources.append(i)
                continue

            # If there is a match, compare based on TLP hierarchy
            # If the TLP is more "secret", remove old source and apply new one
            if (i.tlp and not found.tlp) or (i.tlp and found.tlp and i.tlp < found.tlp):
                new_sources.remove(found)
                new_sources.append(i)

        # Set the source list to the merged source list
        return new_sources

    def to_dict(self):
        output = {'name': self.name}
        if self.tlp:
            output['tlp_id'] = self.tlp

        return output


class ThreatQObject(object):
    """
    Object to encapsulate all object types in ThreatQ
    """

    # This list is mostly used so we know which relationships to pull from API responses.
    object_list = ObjectType.get_all()

    def __init__(self, tq, object_type):
        self.tq = tq
        self.api_name = object_type

        # Object metadata
        self.oid = None
        self.value = ''
        self.name = ''
        self.title = ''
        self.description = ''
        self.descriptions = []
        self.attributes = []
        self.published_at = None
        self.happened_at = None
        self.comments = []
        self.tlp = None
        self.status_id = None
        self.status = None
        self.type_id = None
        self.type = None
        self.sources = []
        self.tags = []

        # Related objects
        self.relationships = {}
        self.metadata = {}

    def _get_base_endpoint_name(self):
        return self.api_name

    def _get_api_endpoint(self):
        return '/api/' + self.api_name + '/' + str(self.oid)

    def _id(self):
        """
        Get the ID of this object within its namespace
        """

        return self.oid

    def _set_id(self, value):
        """
        Set the ID value
        """

        self.oid = value
        return self

    def _get_unique_identifier(self):
        """
        Get a string representation of the object that should be unique based
        on how the ThreatQ API would handle it.

        Certain objects have different unique identifiers. If it's not based on multiple
        fields, it will be based on either the value, name, or title.
        """

        if self.api_name == ObjectType.EVENT:
            return '{}-{}-{}'.format(self.title, self.type, self.happened_at)
        elif self.api_name == ObjectType.SIGNATURE:
            return '{}-{}'.format(self.name, self.type)
        elif self.api_name == ObjectType.ATTACHMENT:
            return '{}-{}'.format(self.title, self.type)
        elif self.api_name == ObjectType.INDICATOR:
            return '{}-{}'.format(self.value, self.type)
        else:
            return self.value or self.name or self.title

    def add_supported_object_type(self, obj_type):
        """
        Add a supported object type to the list of object types
        """

        if obj_type not in self.object_list:
            self.object_list.append(obj_type)

    def set_value(self, value):
        """
        Set the value for the custom object
        """

        # Fix any user errors ;)
        if self.api_name == ObjectType.ADVERSARY:
            self.name = value
        elif self.api_name == ObjectType.EVENT:
            self.title = value
        else:
            self.value = value

    def set_type(self, type_value):
        """
        Set the type for the object
        """

        if isinstance(type_value, int):
            self.type_id = type_value
        else:
            self.type = type_value

    def set_status(self, status):
        """
        Set the status for the object
        """

        if isinstance(status, int):
            self.status_id = status
        else:
            self.status = status

    def set_TLP(self, tlp):
        """
        Set the tlp for the custom object
        """

        self.tlp = tlp

    def set_name(self, name):
        """
        Set the name for the custom object
        """

        # Fix any user errors ;)
        if self.api_name == ObjectType.INDICATOR:
            self.value = name
        elif self.api_name == ObjectType.EVENT:
            self.title = name
        else:
            self.name = name

    def set_title(self, title):
        """
        Set the title for the custom object
        """

        # Fix any user errors ;)
        if self.api_name == ObjectType.INDICATOR:
            self.value = title
        elif self.api_name == ObjectType.ADVERSARY:
            self.name = title
        else:
            self.title = title

    @overload
    def add_source(self, source: str, *, tlp_id: Optional[int] = None, tlp: Optional[str] = None) -> None:
        ...

    @overload
    def add_source(self, source: ThreatQSource) -> None:
        ...

    @overload
    def add_source(self, source: List[Union[str, ThreatQSource]]) -> None:
        ...

    def add_source(self, *args, **kwargs):
        """
        Handler for adding sources via old vs. new method

        Args:
            source: Can be a string (source name), ThreatQSource object, or list of either
            tlp_id: Optional TLP ID (only used with string sources)
            tlp: Optional TLP string (only used with string sources)
        """

        if len(args) == 1 and isinstance(args[0], str):
            # Add a source to the object
            name = args[0]
            tlp_id = kwargs.get('tlp_id')
            tlp = kwargs.get('tlp')
            if not name:
                return

            src = ThreatQSource(name, tlp=tlp_id or tlp)
            if src and src.name:
                self.sources.append(src)
        elif len(args) == 1 and isinstance(args[0], ThreatQSource):
            source = args[0]
            if source and source.name:
                self.sources.append(source)
        elif len(args) == 1 and isinstance(args[0], list):
            for i in args[0]:
                self.add_source(i)

    def set_system_description(self, description):
        """
        Set the system description for the object.

        This doesn't utilize the multiple descriptions feature. Instead,
        it sets a single system description, sourced as "ThreatQ System"
        """

        self.description = description or ''

    @overload
    def add_description(self, description: 'ThreatQDescription') -> None:
        ...

    @overload
    def add_description(self, value: str, source: str) -> None:
        ...

    def add_description(self, *args):
        """
        Add a description to the object
        """

        if len(args) == 1 and isinstance(args[0], ThreatQDescription):
            description = args[0]
            if description and description.value and description.source:
                self.descriptions.append(description)
        elif len(args) == 2:
            value, source = args
            if not value or not source:
                return

            desc = ThreatQDescription(value, source)
            if desc and desc.value and desc.source:
                self.descriptions.append(desc)

    def add_metadata(self, name, value):
        """
        Add any extra info to the object for tracking
        """

        self.metadata[name] = value

    def relate_indicator(self, indicator):
        """
        Relate an indicator to this object.

        This allows us to relate an Indicator object (old class) to the ThreatQObject.
        """

        obj = indicator
        if isinstance(obj, Indicator):
            obj = ThreatQObject(self.tq, ObjectType.INDICATOR)
            obj._set_id(indicator.iid)

        self.relate_object(ObjectType.INDICATOR, obj)

    def relate_event(self, event):
        """
        Relate an event to this object.

        This allows us to relate an Event object (old class) to the ThreatQObject.
        """

        obj = event
        if isinstance(event, Event):
            obj = ThreatQObject(self.tq, ObjectType.EVENT)
            obj._set_id(event.eid)

        self.relate_object(ObjectType.EVENT, obj)

    def relate_adversary(self, adversary):
        """
        Relate an adversary to this object.

        This allows us to relate an Adversary object (old class) to the ThreatQObject.
        """

        obj = adversary
        if isinstance(obj, Adversary):
            obj = ThreatQObject(self.tq, ObjectType.ADVERSARY)
            obj._set_id(adversary.aid)

        self.relate_object(ObjectType.ADVERSARY, obj)

    @overload
    def relate_object(self, obj: 'ThreatQObject') -> None:
        ...

    @overload
    def relate_object(self, api_name: str, obj: 'ThreatQObject') -> None:
        ...

    def relate_object(self, *args):
        """
        Relates an object based on the ID
        """

        if len(args) == 2 and args[0] and args[1]:
            # Relates an object to another the "old" way
            api_name, obj = args
            if api_name not in self.relationships:
                self.relationships[api_name] = []

            # Don't relate if duplicate
            if any(item.oid == obj.oid for item in self.relationships[api_name] if item.oid is not None):
                return

            self.relationships[api_name].append(obj)
        elif len(args) == 1 and args[0]:
            # Relates an object to another the "new" way
            obj = args[0]
            if obj.api_name not in self.relationships:
                self.relationships[obj.api_name] = []

            # Don't relate if duplicate
            if any(item.oid == obj.oid for item in self.relationships[obj.api_name] if item.oid is not None):
                return

            self.relationships[obj.api_name].append(obj)

    def fill_from_api_response(self, api_response, sources=[], attr_sources=[]):
        """
        Fill ourselves in based on an API response
        """

        # Load basic data
        self.oid = api_response.get('id')
        self.value = api_response.get('value', '')
        self.name = api_response.get('name', '')
        self.title = api_response.get('title', '')
        self.description = api_response.get('description', '')
        self.descriptions = [
            ThreatQDescription(desc['value'], desc['source_name'])
            for desc in api_response.get('descriptions', [])
            if isinstance(desc, dict) and 'value' in desc and 'source_name' in desc
        ]
        self.happened_at = api_response.get('happened_at')
        self.type_id = api_response.get('type_id')
        self.status_id = api_response.get('status_id')

        if 'type' in api_response and isinstance(api_response['type'], str):
            self.type = api_response['type']
        elif 'type' in api_response and 'name' in api_response['type']:
            self.type = api_response['type']['name']

        if 'status' in api_response and isinstance(api_response['status'], str):
            self.status = api_response['status']
        elif 'status' in api_response and 'name' in api_response['status']:
            self.status = api_response['status']['name']

        # Load relationships
        for item in self.object_list:
            if item in api_response:
                # Make sure we have a place to store the relationship
                if item not in self.relationships:
                    self.relationships[item] = []

                # Turn all dictionaries into Threat objects
                for rel in api_response.get(item, []):
                    obj = ThreatQObject(self.tq, item)
                    obj.fill_from_api_response(rel)
                    self.relationships[item].append(obj)

        # Load soures
        for item in api_response.get('sources', []):
            self.add_source(item['name'], tlp_id=item.get('tlp_id'), tlp=item.get('tlp'))
        for item in sources:
            if isinstance(item, dict):
                self.add_source(item['name'], tlp_id=item.get('tlp_id'), tlp=item.get('tlp'))
            else:
                self.add_source(item)

        # Load tags
        for item in (api_response.get('tags', []) or []):
            if isinstance(item, str):
                self.add_tag(item)
            elif isinstance(item, dict) and 'name' in item:
                self.add_tag(item['name'])

        # Load attributes
        for item in api_response.get('attributes', []):
            if not item['name'] or not item['value']:  # You wouldn't think this would get hit, but it can
                continue

            attr_src = item.get('sources', [])

            # Append custom attribute sources
            if attr_sources:
                for src in attr_sources:
                    if isinstance(item, dict):
                        attr_src.append(src)
                    else:
                        attr_src.append({'name': src})

            self.add_attribute(item['name'], item['value'], sources=attr_sources, tlp=item.get('tlp'))

        # Load comments
        self.comments = api_response.get('comments', [])

        return self

    @staticmethod
    def bulk_upload(tq, objects, show_debug=True, ignored_fields=[], raise_errors=False):
        """
        Bulk upload a list of ThreatObjects
        """

        if not objects:
            return []

        # Load the obejcts
        data = [obj._to_dict(ignore=ignored_fields) for obj in objects if obj]
        output = []
        i = 0
        batch = 500

        # Create batches to upload
        while i < len(data):
            delay = randint(1, 3)
            if show_debug:
                logger.debug('Bulk uploading [{}] entries {} - {}'.format(objects[0].api_name, i, i + batch))

            try:
                # Upload the objects
                res = tq.post('/api/{}/consume'.format(objects[0].api_name), data=data[i:i + batch])
                res = [] if not res else res.get('data', [])

                # Extract errors from the response
                errors = [item['errors'] for item in res if item.get('errors')]
                error_keys = {}
                if errors:
                    for error in errors:
                        error_keys.update(error)
                if error_keys:
                    err_str = 'Errors encountered during bulk upload: {}'.format(error_keys)
                    if raise_errors:
                        raise ValueError(err_str)
                    else:
                        logger.error(err_str)

                output.extend(res)

                # Load in the ID from the upload
                for item in res:
                    for obj in objects:
                        if (
                            obj.name and obj.name == item.get('name') or
                            obj.value and obj.value == item.get('value') or
                            (obj.api_name == ObjectType.EVENT and obj.title and obj.title == item.get('title') and
                                obj.happened_at and obj.happened_at == item.get('happened_at')) or
                            (obj.api_name != ObjectType.EVENT and obj.title and obj.title == item.get('title'))
                        ):
                            obj._set_id(item.get('id'))
                            break
            except ValueError as e:
                raise e
            except Exception:
                logger.error('Failed to upload entries {} - {}. Continuing...'.format(i, i + batch))

            sleep(delay)
            i += batch

        return output

    @staticmethod
    def bulk_upload_all(tq, objects, show_debug=True, ignored_fields=[], raise_errors=False):
        """
        Bulk upload all ThreatObjects, including relationships.

        By default the `bulk_upload` method only uploads the top-level objects, and includes the IDs
        for relationships, when available. However, IDs will only be available if the related objects
        have been uploaded from a prior API call. This method will extrapolate the relationships,
        upload them, and then upload the top-level objects.

        This allows the developer to not have to worry about the order of uploads, and can make
        a single function call to upload all objects and their relationships.

        :param tq: The ThreatQ instance to use for the API calls
        :param objects: A list of ThreatQObject instances to upload
        :param show_debug: Whether to show debug messages during the upload
        :param ignored_fields: Fields to ignore when serializing the objects
        :param raise_errors: Whether to raise errors encountered during the upload
        :return: A list of the uploaded objects with their IDs set
        """

        # Aggregate all relationship by object type for the input objects
        relationship_objects = {}
        for obj in objects:
            if not isinstance(obj, ThreatQObject):
                continue

            for rel_type, rel_objects in obj.relationships.items():
                if rel_type not in relationship_objects:
                    relationship_objects[rel_type] = []
                relationship_objects[rel_type].extend(rel_objects)

        # Upload all relationships first
        # This will insert the IDs into the objects
        for rel_type, rel_objects in relationship_objects.items():
            ThreatQObject.bulk_upload(
                tq,
                [obj for obj in rel_objects if isinstance(obj, ThreatQObject)],
                show_debug=show_debug,
                ignored_fields=ignored_fields,
                raise_errors=raise_errors
            )

        # Upload the top-level objects
        # This will use the IDs from the relationships to set the IDs on the objects
        return ThreatQObject.bulk_upload(
            tq,
            objects,
            show_debug=show_debug,
            ignored_fields=ignored_fields,
            raise_errors=raise_errors
        )

    def _to_dict(self, ignore=[]):
        """
        Serialize this object to a representation suitable for upload to ThreatQ
        """

        output = {}

        if not self.value and not self.name and not self.title:
            raise ValueError('Threat Object has no value or name!')

        # The default fields
        if self.value:
            output['value'] = self.value
        if self.name:
            output['name'] = self.name
        if self.title:
            output['title'] = self.title
        if self.description and 'description' not in ignore:
            # Need this case because of the techdebt in the API
            if self.api_name == ObjectType.ADVERSARY:
                output['description'] = [{'value': self.description}]
            else:
                output['description'] = self.description

        if self.descriptions and 'descriptions' not in ignore:
            output['descriptions'] = [desc.to_dict() for desc in self.descriptions]

        if self.oid and 'id' not in ignore:
            output['id'] = self.oid
        if self.comments and 'comments' not in ignore:
            output['comments'] = self.comments
        if self.tags and 'tags' not in ignore:
            output['tags'] = [{'name': x} if isinstance(x, str) else x for x in self.tags]
        if self.attributes and 'attributes' not in ignore:
            self.attributes = ThreatQAttribute.merge_attributes(self.attributes)
            output['attributes'] = [
                attr.to_results()
                for attr in self.attributes
                if attr and isinstance(attr, ThreatQAttribute)
            ]

            # Flatten the list so it's not nested lists
            output['attributes'] = Utils.flatten(output['attributes'])
        if self.tlp and self.tlp in TLP._tlp_map and 'tlp' not in ignore:
            output['tlp_id'] = TLP._tlp_map.get(self.tlp)
        if self.status and 'status' not in ignore:
            output['status'] = {'name': self.status}
        elif self.status_id and 'status' not in ignore:
            output['status_id'] = self.status_id
        if self.type and 'type' not in ignore:
            output['type'] = {'name': self.type}
        elif self.type_id and 'type' not in ignore:
            output['type_id'] = self.type_id
        if self.sources and 'sources' not in ignore:
            self.sources = ThreatQSource.merge_sources(self.sources)  # Merge the sources by hierarchy
            output['sources'] = [
                src.to_dict() for src in self.sources if src and isinstance(src, ThreatQSource)]
        if self.happened_at and 'happened_at' not in ignore:
            output['happened_at'] = self.happened_at

        # Add relationships
        if 'relationships' not in ignore:
            for k, v in self.relationships.items():
                output[k] = []
                for item in v:
                    # Only add if an ID is available
                    if isinstance(item, dict) and 'id' in item:
                        output[k].append({'id': item['id']})
                    elif isinstance(item, ThreatQObject) and item.oid:
                        output[k].append({'id': item.oid})

        if self.published_at and 'published_at' not in ignore:
            output['published_at'] = self.published_at

        return output

    def add_comment(self, value):
        """
        Add a comment to a custom object
        """

        if not value:
            raise Exception('Cannot add a comment to a Threat Object without a value!')

        self.comments.append({'value': value})

    def get_comments(self):
        """
        Gets comments for a custom object
        """

        if not self.oid:
            raise Exception('Cannot get comments for a Threat Object without an ID!')

        p = {'with': 'sources'}
        res = self.tq.get(self._get_api_endpoint() + '/comments', params=p)
        self.comments = res.get('data')

        return self.comments

    @overload
    def add_attribute(self, attribute: 'ThreatQAttribute') -> 'ThreatQObject':
        ...

    @overload
    def add_attribute(self, key: str, value: Union[str, bool, int], *,
                      sources: Optional[Union[str, List[str], ThreatQSource, List[ThreatQSource]]] = None,
                      tlp: Optional[Union[str, int]] = None) -> 'ThreatQObject':
        ...

    def add_attribute(self, *args, **kwargs):
        if len(args) == 1:
            # Adds a ThreatQ Attribute object as an attribute
            attribute = args[0]
            if isinstance(attribute, list):
                for i in attribute:
                    if isinstance(i, ThreatQAttribute):
                        self.add_attribute(i)
            elif isinstance(attribute, ThreatQAttribute) and attribute.name and attribute.value:
                self.attributes.append(attribute)
        elif len(args) == 2:
            key, value = args
            sources = kwargs.get('sources')
            tlp = kwargs.get('tlp')
            if not key or not value:
                return

            if isinstance(value, bool):
                value = 'true' if value else 'false'

            attr = ThreatQAttribute(key, value, sources=sources, tlp=tlp)
            if attr and attr.name and attr.value:
                self.attributes.append(attr)

        return self

    def get_attributes(self):
        """
        Get attributes associated with this object

        :raises: :py:class:`~threatqsdk.exceptions.NotCreatedError` if
                the object has yet to be created
        """

        if not self.oid:
            raise Exception('Cannot get attributes of a Threat Object without an ID!')

        endpoint = self._get_api_endpoint() + '/attributes'
        results = self.tq.get(endpoint, withp='attribute')
        if 'data' not in results:
            return []

        self.attributes = results['data']
        return self.attributes

    def _get_api_suffix(self, obj_type):
        return obj_type._get_base_endpoint_name()

    def get_related_objects(self, obj_type):
        """
        Get related objects
        """

        if not self.oid:
            raise Exception('Cannot get related objects of the Threat Object without an ID!')

        suffix = self._get_api_suffix(obj_type)
        if obj_type == self.__class__ and suffix == ObjectType.ADVERSARY:
            return []
        endpoint = self._get_api_endpoint() + '/' + suffix
        results = self.tq.get(endpoint)
        if 'data' not in results:
            return []

        tr = []
        for obj in results['data']:
            inst = obj_type(self.tq)
            inst.fill_from_api_response(obj)
            tr.append(inst)

        return tr

    def _object_url(self, oid):
        """
        Get a link to the identity suitable for presentation to an
        end user

        :param int iid: Identity ID
        """

        if not self.oid:
            raise Exception('Cannot get Threat Object URL without an ID!')

        base = self.tq.threatq_host + '/{}/'.format(self.add_attribute)
        return base + str(oid) + '/details'

    def upload(self):
        """
        Upload object to ThreatQ
        """

        ThreatQObject.bulk_upload(self.tq, [self])

    def find(self, withp=''):
        """
        Finds an object by its value
        """

        params = {}
        if self.value:
            params['value'] = self.value
        elif self.name:
            params['name'] = self.name
        elif self.title:
            params['title'] = self.title
        if withp:
            params['with'] = withp

        res = self.tq.get('/api/{}'.format(self.api_name), params=params)
        if res and res.get('data') and res['data']:
            self.fill_from_api_response(res['data'][0])

        return self

    def add_tag(self, tag_name):
        self.add_tags(tag_name)

    def add_tags(self, tags):
        if not isinstance(tags, list):
            tags = [tags]

        for tag in tags:
            if not tag:
                continue

            if not any(Utils.compare_strs(tag, item) for item in self.tags if item):
                self.tags.append(tag)


class ThreatQAttribute(object):

    def __init__(self, name, value, sources=[], tlp=None, condition=None):
        """
        An encapsulation of a ThreatQ attribute

        Parameters:
            - name (str): The name of the attribute
            - value (str): The value of the attribute
            - sources (any): Sources for the attribute
            - tlp (str,int): Default TLP for the attribute
            - condition (bool): Whether or not the attribute should be added
        """

        self.name = name
        self.value = value
        self.sources = ThreatQSource.make_source_list(sources)
        self.tlp = TLP.parse_tlp(tlp)
        self.condition = condition

    def should_add(self, name, value):
        """
        Check if the attribute should be added
        """

        # If the user sets a condition, use that
        if self.condition:
            return bool(self.condition)

        return bool(name) and bool(value)

    @staticmethod
    def merge_attributes(attribute_list):
        """
        Merge sources with the same name together.
        This is so we can apply TLPs by hierarchy.
        """

        new_attrs = []
        for i in attribute_list:
            # Find a match
            found = None
            for j in range(len(new_attrs)):
                if i.name == new_attrs[j].name and i.value == new_attrs[j].value:
                    found = j
                    break

            # If there is no match, add the attribute
            if not found:
                new_attrs.append(i)
                continue

            # If there is a match, merge the sources
            new_attrs[found].sources.extend(i.sources)

        # Set the source list to the merged source list
        return new_attrs

    @overload
    def add_source(self, source: str, *, tlp: Optional[Union[str, int]] = None) -> None:
        ...

    @overload
    def add_source(self, source: 'ThreatQSource', *, tlp: Optional[Union[str, int]] = None) -> None:
        ...

    @overload
    def add_source(self, source: Dict[str, Any], *, tlp: Optional[Union[str, int]] = None) -> None:
        ...

    @overload
    def add_source(self, source: List[Union[str, 'ThreatQSource', Dict[str, Any]]], *,
                   tlp: Optional[Union[str, int]] = None) -> None:
        ...

    def add_source(self, source, tlp=None):
        """
        Adds a source to the list
        """

        if not source:
            return

        if isinstance(source, ThreatQSource):
            self.sources.append(source)
        elif isinstance(source, dict) and 'name' in source:
            if tlp:
                source['tlp'] = tlp
            self.sources.extend(ThreatQSource.make_source_list(source))
        elif isinstance(source, str):
            for i in source.split(','):
                self.sources.append(ThreatQSource(i, tlp=tlp))
        elif isinstance(source, list):
            for i in source:
                self.add_source(i, tlp=tlp)

    def to_dict(self, name, value, sources=[], tlp=None):
        output = {'name': name, 'value': value}
        if isinstance(output['value'], bool):
            output['value'] = 'true' if output['value'] else 'false'
        elif isinstance(output['value'], int):
            output['value'] = str(output['value'])

        if sources:
            sources = ThreatQSource.merge_sources(sources)  # Merge the sources by hierarchy
            output['sources'] = [src.to_dict() for src in sources if src]
        if tlp:
            output['tlp_id'] = tlp

        return output

    def to_results(self):
        output = []

        values = self.value if isinstance(self.value, list) else [self.value]
        for value in values:
            item = self.to_dict(self.name, value, sources=self.sources, tlp=self.tlp)
            if self.should_add(item['name'], item['value']):
                output.append(item)

        return output


class ThreatQDescription(object):
    """
    An encapsulation of a ThreatQ description
    """

    def __init__(self, value, source):
        """
        Initialize the description with a value
        """

        self.value = value
        self.source = ThreatQSource.make_source_list(source)[0]

    def to_dict(self):
        """
        Convert the description to a dictionary format
        """

        output = {'value': self.value, 'source_name': self.source.name}
        if self.source.tlp:
            output['tlp_id'] = self.source.tlp

        return output


class TLP:
    """
    A class to encapsulate TLP values
    """

    RED = 'red'
    AMBER = 'amber'
    GREEN = 'green'
    WHITE = 'white'
    AMBER_STRICT = 'amber+strict'

    _tlp_map = {
        'red': 1,
        'amber': 2,
        'green': 3,
        'white': 4,
        'amber+strict': 6
    }

    @staticmethod
    def get_tlp_name(tlp_id):
        """
        Get the TLP name based on the ID
        """

        for name, id_ in TLP._tlp_map.items():
            if id_ == tlp_id:
                return name

        return None

    @staticmethod
    def get_tlp_id(tlp):
        return TLP._tlp_map.get(tlp.lower(), None)

    @staticmethod
    def parse_tlp(tlp):
        """
        Parse a generic TLP string/int into a valid ThreatQ one
        """

        if tlp and isinstance(tlp, str) and tlp in TLP._tlp_map.keys():
            return TLP.get_tlp_id(tlp)
        elif tlp and isinstance(tlp, int) and tlp in TLP._tlp_map.values():
            return tlp
        elif tlp and isinstance(tlp, TLP):
            return tlp.value


class Utils:

    @staticmethod
    def compare_strs(value1, value2):
        """
        Helper for comparing strings in a standard format
        """

        return Utils.standardize_str(value1) == Utils.standardize_str(value2)

    @staticmethod
    def standardize_str(value):
        """
        Standardizes a string for comparison

        Parameters:
            - value (str): The string to standardize
        """

        if not value:
            return value

        value = value.lower()
        value = value.replace(' ', '')
        value = value.replace('_', '')
        return value.strip()

    @staticmethod
    def flatten(value, depth=float("inf")):
        """
        Get a flat list of all values in iterables and nested iterables.
        """
        if depth is None:
            depth = float("inf")
        if depth == 0:
            return value
        return list(
            chain.from_iterable(
                Utils.flatten(item, depth=depth - 1) if isinstance(item, (tuple, list, types.GeneratorType)) else [item]
                for item in value
            )
        )

    @staticmethod
    def snake_case_to_camel_case(snake_str):
        """
        Convert a snake_case string to camelCase.

        This is useful for converting API names to class names for use in `with` parameters.
        """

        components = snake_str.split('_')
        return components[0] + ''.join(x.title() for x in components[1:]) if len(components) > 1 else components[0]
