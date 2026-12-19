"""Real rendition commands composed into the existing isolated controlled CLI.

Only the original session/host/source/approval/C11/Outbox owners are used.
The generated input file is ephemeral; an explicit generate_draft command then
uses the original guarded file-reading draft route with an exact byte pin.
"""
from dataclasses import asdict
import os
from pathlib import Path
import stat
import uuid

from scripts.studio_sprint_online import local_path
from xcsoa_runtime.artifacts.document_artifacts import DocumentArtifactAdapter
from xcsoa_runtime.artifacts.document_artifacts import DocumentInput
from xcsoa_runtime.artifacts.document_artifacts import DocumentSource
from xcsoa_runtime.artifacts.document_artifacts import FORMATS
from xcsoa_runtime.workspace.storage import digest
from xcsoa_runtime.execution.archive.studio_archive_adapter import _child
from xcsoa_runtime.execution.archive.studio_archive_adapter import ArchiveWriter

KINDS=frozenset({'generate_export','generate_draft'})


def _read_input(fd,name,expected):
    file=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
    try:
        st=os.fstat(file)
        if (not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid() or st.st_nlink!=1
                or st.st_mode&0o077 or st.st_size!=len(expected)):
            raise ValueError('PRIVATE_IMMUTABLE_GENERATED_INPUT_REQUIRED')
        with os.fdopen(file,'rb',closefd=False) as stream:raw=stream.read(len(expected)+1)
        if raw!=expected:raise ValueError('GENERATED_INPUT_BYTES_CHANGED')
    finally:os.close(file)


def _materialize(session,ctx,artifact):
    session.host.current(ctx,command=True)
    root=local_path(session.root)
    rootfd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    inputs=None
    try:
        inputs=_child(rootfd,'inputs',create=True)
        name='generated-'+artifact.content_sha256+'.'+artifact.format
        try:_read_input(inputs,name,artifact.raw)
        except FileNotFoundError:
            temporary='.generated-'+uuid.uuid4().hex
            file=os.open(temporary,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=inputs)
            try:
                with os.fdopen(file,'wb',closefd=False) as stream:
                    stream.write(artifact.raw);stream.flush();os.fsync(file)
                session.host.current(ctx,command=True)
                try:os.link(temporary,name,src_dir_fd=inputs,dst_dir_fd=inputs,follow_symlinks=False)
                except FileExistsError:pass
            finally:
                os.close(file);os.unlink(temporary,dir_fd=inputs)
            os.fsync(inputs)
            _read_input(inputs,name,artifact.raw)
        ArchiveWriter._lineage(rootfd,('inputs',),(inputs,))
        session.host.current(ctx,command=True)
        return name
    finally:
        if inputs is not None:os.close(inputs)
        os.close(rootfd)


def execute_format_command(session,command):
    fields={'kind','artifact_id','version','expected_latest_version','format','title','paragraphs','sheets'}
    if (type(command) is not dict or set(command)!=fields or command['kind'] not in KINDS
            or command['format'] not in FORMATS):
        raise ValueError('EXACT_CONTROLLED_FORMAT_COMMAND_REQUIRED')
    if session.host is None:raise ValueError('AUTHENTICATED_INGRESS_REQUIRED_FIRST')
    ctx=session.host.current(command=True)
    version=command['version'];latest=command['expected_latest_version']
    if (type(version) is not int or version<1
            or latest is not None and (type(latest) is not int or latest<1)):
        raise ValueError('EXACT_DRAFT_VERSION_REQUIRED_BEFORE_GENERATION')
    operation=dict(artifact_id=command['artifact_id'],version=version)
    session.host.authorize_artifact(ctx,None,'CREATE_DRAFT',operation)
    anchor=DocumentSource.from_dict(session.runtime.sources.reference(ctx,ctx.envelope.message.message_id))
    document=DocumentInput.from_envelope(dict(schema='XUANWU_DOCUMENT_V1',
        title=command['title'],paragraphs=command['paragraphs'],sources=[asdict(anchor)],
        version=version,sheets=command['sheets']))
    def original_host_policy(context,envelope,phase):
        session.host.current(context,command=True)
        return session.host.authorize_artifact(context,None,'CREATE_DRAFT',operation)
    adapter=DocumentArtifactAdapter(session.runtime.sources,authorize_artifact=original_host_policy,
        xlsx_renderer=session.xlsx_renderer)
    artifact=adapter.generate(ctx,document,command['format'])
    if len(artifact.raw)>session.config['host']['max_bytes']:
        raise ValueError('HOST_DOCUMENT_BYTE_POLICY')
    input_ref=_materialize(session,ctx,artifact)
    result=dict(schema='CONTROLLED_GENERATED_FORMAT_V1',status='EPHEMERAL_EXPORTED',
        artifact_id=command['artifact_id'],rendition_id=artifact.artifact_id,
        format=artifact.format,version=version,sha256=artifact.content_sha256,size=len(artifact.raw),
        purpose=artifact.purpose,audience_ref=artifact.audience_ref,scope_sha256=artifact.scope_sha256,
        source_bindings=artifact.metadata()['source_bindings'],document_sha256=digest(document.envelope()),
        format_media_type=FORMATS[artifact.format],input_ref=input_ref,
        lifecycle='ephemeral',confirmed=False,current=False,delivery='NOT_REQUESTED')
    if command['kind']=='generate_draft':
        row=session.command(dict(kind='draft',artifact_id=command['artifact_id'],version=version,
            input_ref=input_ref,expected_latest_version=latest,
            input_pin=dict(sha256=artifact.content_sha256,size=len(artifact.raw))))
        if (row['sha256']!=artifact.content_sha256 or row['size']!=len(artifact.raw)
                or row['version']!=version or row['purpose']!=artifact.purpose):
            raise ValueError('GENERATED_DRAFT_SOURCE_BINDING_CHANGED')
        result.update(status='DRAFT_REGISTERED',lifecycle='formal',state=row['state'],draft=row)
    return result
