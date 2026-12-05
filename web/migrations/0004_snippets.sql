-- 0 = code lines are dropped from uploads and were deleted from stored findings
ALTER TABLE workspaces ADD COLUMN store_snippets INTEGER NOT NULL DEFAULT 1;
