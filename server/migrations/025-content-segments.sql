ALTER TABLE value_contents ADD COLUMN replaces_id uuid;
CREATE INDEX value_contents_pending_creator ON value_contents(creator_id)
  WHERE resource_id IS NULL AND released_at IS NULL;
CREATE UNIQUE INDEX value_contents_pending_replacement ON value_contents(replaces_id)
  WHERE resource_id IS NULL AND released_at IS NULL AND replaces_id IS NOT NULL;
CREATE TABLE value_content_segments (
  key text PRIMARY KEY,
  content_id uuid REFERENCES value_contents(id) ON DELETE CASCADE,
  segment_index integer NOT NULL CHECK (segment_index >= 0),
  state text NOT NULL CHECK (state IN ('writing', 'stored', 'discarded')),
  growth integer NOT NULL DEFAULT 0 CHECK (growth >= 0),
  retry_at timestamptz NOT NULL DEFAULT now(),
  CHECK (content_id IS NOT NULL OR state = 'discarded')
);
CREATE INDEX value_content_segments_content ON value_content_segments(content_id);
CREATE UNIQUE INDEX value_content_segments_writing ON value_content_segments(content_id) WHERE state = 'writing';
CREATE UNIQUE INDEX value_content_segments_stored ON value_content_segments(content_id,segment_index) WHERE state = 'stored';
CREATE INDEX value_content_segments_retry ON value_content_segments(retry_at,key) WHERE state <> 'stored';
INSERT INTO value_content_segments(key,content_id,segment_index,state)
SELECT 'contents/' || content.id || '/' || segment.segment_index, content.id, segment.segment_index, 'stored'
FROM value_contents content
CROSS JOIN LATERAL generate_series(0,content.segments - 1) segment(segment_index);
