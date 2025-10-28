import request from 'supertest';
import { app } from '../src/app';
import { setupTestDB, teardownTestDB, resetDB } from './helpers/db';
import { User } from '../src/models/User';
import { Post } from '../src/models/Post';
import { Comment } from '../src/models/Comment';
import { Notification } from '../src/models/Notification';
import { Like } from '../src/models/Like';
import { SavedItem } from '../src/models/SavedItem';

async function registerAndLogin(email: string, password = 'password123', name = 'User') {
  const reg = await request(app).post('/api/auth/register').send({ email, password, name }).expect(201);
  return { user: reg.body.user, tokens: reg.body.tokens } as any;
}

describe('Posts & Comments', () => {
  beforeAll(async () => {
    await setupTestDB();
  });
  afterAll(async () => {
    await teardownTestDB();
  });
  afterEach(async () => {
    await resetDB();
  });

  it('create/update/freeze/unfreeze/hard delete with cascade', async () => {
    const a = await registerAndLogin('a@test.com');
    const b = await registerAndLogin('admin@test.com');
    await User.updateOne({ _id: b.user.id }, { $set: { role: 'admin' } });

    const postRes = await request(app)
      .post('/api/posts')
      .set('Authorization', `Bearer ${a.tokens.accessToken}`)
      .send({ content: 'Hello', media: [] })
      .expect(201);
    const postId = postRes.body.post._id;

    // update by author
    await request(app)
      .patch(`/api/posts/${postId}`)
      .set('Authorization', `Bearer ${a.tokens.accessToken}`)
      .send({ content: 'Updated' })
      .expect(200);

    // freeze by user forbidden
    await request(app)
      .post(`/api/posts/${postId}/freeze`)
      .set('Authorization', `Bearer ${a.tokens.accessToken}`)
      .send({ reason: 'violation' })
      .expect(403);

    // freeze by admin OK
    await request(app)
      .post(`/api/posts/${postId}/freeze`)
      .set('Authorization', `Bearer ${b.tokens.accessToken}`)
      .send({ reason: 'violation' })
      .expect(200);

    // cannot update when frozen for non-admin
    await request(app)
      .patch(`/api/posts/${postId}`)
      .set('Authorization', `Bearer ${a.tokens.accessToken}`)
      .send({ content: 'Try' })
      .expect(403);

    // unfreeze
    await request(app)
      .post(`/api/posts/${postId}/unfreeze`)
      .set('Authorization', `Bearer ${b.tokens.accessToken}`)
      .expect(200);

    // create comments and nested replies
    const c1 = await request(app)
      .post('/api/comments')
      .set('Authorization', `Bearer ${a.tokens.accessToken}`)
      .send({ postId, content: 'c1' })
      .expect(201);
    const c1Id = c1.body.comment._id;
    const c2 = await request(app)
      .post('/api/comments')
      .set('Authorization', `Bearer ${a.tokens.accessToken}`)
      .send({ postId, parentComment: c1Id, content: 'c2' })
      .expect(201);

    // seed related records for cascade
    await Notification.create({ user: a.user.id, type: 'mention', targetType: 'post', targetId: postId });
    await Like.create({ user: a.user.id, post: postId });
    await Like.create({ user: a.user.id, comment: c1Id });
    await SavedItem.create({ user: a.user.id, post: postId });

    // hard delete post by admin
    await request(app)
      .delete(`/api/posts/${postId}/hard`)
      .set('Authorization', `Bearer ${b.tokens.accessToken}`)
      .send({ reason: 'bad' })
      .expect(200);

    expect(await Post.findById(postId)).toBeNull();
    expect(await Comment.find({ post: postId }).countDocuments()).toBe(0);
    expect(await Notification.find({ targetType: 'post', targetId: postId }).countDocuments()).toBe(0);
    expect(await SavedItem.find({ post: postId }).countDocuments()).toBe(0);
    expect(await Like.find({ post: postId }).countDocuments()).toBe(0);
  });

  it('hard delete comment cascades its replies', async () => {
    const a = await registerAndLogin('x@test.com');
    const b = await registerAndLogin('adminx@test.com');
    await User.updateOne({ _id: b.user.id }, { $set: { role: 'admin' } });

    const postRes = await request(app)
      .post('/api/posts')
      .set('Authorization', `Bearer ${a.tokens.accessToken}`)
      .send({ content: 'Hello' })
      .expect(201);
    const postId = postRes.body.post._id;

    const c1 = await request(app)
      .post('/api/comments')
      .set('Authorization', `Bearer ${a.tokens.accessToken}`)
      .send({ postId, content: 'c1' })
      .expect(201);
    const c1Id = c1.body.comment._id;

    const c2 = await request(app)
      .post('/api/comments')
      .set('Authorization', `Bearer ${a.tokens.accessToken}`)
      .send({ postId, parentComment: c1Id, content: 'c2' })
      .expect(201);

    await request(app)
      .delete(`/api/comments/${c1Id}/hard`)
      .set('Authorization', `Bearer ${b.tokens.accessToken}`)
      .send({ reason: 'bad' })
      .expect(200);

    expect(await Comment.findById(c1Id)).toBeNull();
    expect(await Comment.findById(c2.body.comment._id)).toBeNull();
  });
});
