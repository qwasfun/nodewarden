import assert from 'node:assert/strict';
import test from 'node:test';
import { buildFolderTree, flattenFolderTree } from '../webapp/src/lib/folder-tree';
import { normalizeBitwardenImport } from '../webapp/src/lib/import-formats-bitwarden';

test('imported items keep their folder and source IDs when duplicate paths are displayed together', () => {
  const folders = [
    { id: 'first', name: 'Work/Shared' },
    { id: 'parent', name: 'Work' },
    { id: 'second', name: 'Work/Shared' },
  ];
  const imported = normalizeBitwardenImport({
    folders,
    items: [{ id: 'A', folderId: 'second' }, { id: 'B', folderId: 'first' }],
  });
  const rows = flattenFolderTree(buildFolderTree(folders), new Set());
  assert.deepEqual(rows.map(({ folder, label, depth }) => [folder.id, label, depth]), [
    ['parent', 'Work', 0], ['first', 'Shared', 1], ['second', 'Shared', 1],
  ]);
  assert.deepEqual(imported.folderRelationships.map(({ key, value }) => [
    imported.ciphers[key].id, folders[value].id,
  ]), [['A', 'second'], ['B', 'first']]);
});

test('collapsing a restored folder hides its descendants but keeps paths without a matching parent', () => {
  const tree = buildFolderTree([
    { id: 'a', name: 'encrypted', decName: 'Work' },
    { id: 'b', name: 'encrypted', decName: 'Work/Shared' },
    { id: 'c', name: 'encrypted', decName: 'Work/Shared/Private' },
    { id: 'd', name: 'encrypted', decName: 'Work/Missing/Other' },
  ]);
  assert.deepEqual(flattenFolderTree(tree, new Set(['a'])).map((row) => row.label), ['Work', 'Work/Missing/Other']);
  assert.deepEqual(flattenFolderTree(tree, new Set()).map((row) => row.depth), [0, 1, 2, 0]);
});
