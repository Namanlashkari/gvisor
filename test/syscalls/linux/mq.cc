// Copyright 2021 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#include <fcntl.h>
#include <linux/capability.h>
#include <mqueue.h>
#include <sched.h>
#include <signal.h>
#include <sys/poll.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <string>
#include <vector>

#include "gmock/gmock.h"
#include "gtest/gtest.h"
#include "absl/flags/flag.h"
#include "absl/strings/str_format.h"
#include "absl/time/clock.h"
#include "absl/time/time.h"
#include "test/util/capability_util.h"
#include "test/util/cleanup.h"
#include "test/util/file_descriptor.h"
#include "test/util/fs_util.h"
#include "test/util/linux_capability_util.h"
#include "test/util/mount_util.h"
#include "test/util/posix_error.h"
#include "test/util/signal_util.h"
#include "test/util/temp_path.h"
#include "test/util/test_util.h"
#include "test/util/thread_util.h"

#define NAME_MAX 255

ABSL_FLAG(int32_t, scratch_uid, 65534, "scratch UID");

namespace gvisor {
namespace testing {
namespace {

// PosixQueue is a RAII class used to automatically clean POSIX message queues.
class PosixQueue {
 public:
  PosixQueue(mqd_t fd, std::string name) : fd_(fd), name_(std::string(name)) {}
  PosixQueue(const PosixQueue&) = delete;
  PosixQueue& operator=(const PosixQueue&) = delete;

  // Move constructor.
  PosixQueue(PosixQueue&& q) {
    fd_ = q.fd_;
    name_ = q.name_;
    // Call PosixQueue::release, to prevent the object being released from
    // unlinking the underlying queue.
    q.release();
  }

  ~PosixQueue() {
    if (fd_ != -1) {
      EXPECT_THAT(mq_close(fd_), SyscallSucceeds());
      EXPECT_THAT(mq_unlink(name_.c_str()), SyscallSucceeds());
    }
  }

  mqd_t fd() { return fd_; }

  const char* name() { return name_.c_str(); }

  mqd_t release() {
    mqd_t old = fd_;
    fd_ = -1;
    return old;
  }

 private:
  mqd_t fd_;
  std::string name_;
};

// MqOpen wraps mq_open(3) using a given name.
PosixErrorOr<PosixQueue> MqOpen(std::string name, int oflag) {
  mqd_t fd = mq_open(name.c_str(), oflag);
  if (fd == -1) {
    return PosixError(errno, absl::StrFormat("mq_open(%s, %d)", name, oflag));
  }
  return PosixQueue(fd, name);
}

// MqOpen wraps mq_open(3) using a given name.
PosixErrorOr<PosixQueue> MqOpen(int oflag, mode_t mode, struct mq_attr* attr) {
  auto name = "/" + NextTempBasename();
  mqd_t fd = mq_open(name.c_str(), oflag, mode, attr);
  if (fd == -1) {
    return PosixError(errno, absl::StrFormat("mq_open(%d)", oflag));
  }
  return PosixQueue(fd, name);
}

// MqOpen wraps mq_open(3) using a generated name.
PosixErrorOr<PosixQueue> MqOpen(std::string name, int oflag, mode_t mode,
                                struct mq_attr* attr) {
  mqd_t fd = mq_open(name.c_str(), oflag, mode, attr);
  if (fd == -1) {
    return PosixError(errno, absl::StrFormat("mq_open(%d)", oflag));
  }
  return PosixQueue(fd, name);
}

// MqUnlink wraps mq_unlink(2).
PosixError MqUnlink(std::string name) {
  int err = mq_unlink(name.c_str());
  if (err == -1) {
    return PosixError(errno, absl::StrFormat("mq_unlink(%s)", name.c_str()));
  }
  return NoError();
}

// MqClose wraps mq_close(2).
PosixError MqClose(mqd_t fd) {
  int err = mq_close(fd);
  if (err == -1) {
    return PosixError(errno, absl::StrFormat("mq_close(%d)", fd));
  }
  return NoError();
}

// Test simple opening and closing of a message queue.
TEST(MqTest, Open) {
  ASSERT_NO_ERRNO(MqOpen(O_RDWR | O_CREAT | O_EXCL, 0777, nullptr));
}

TEST(MqTest, ModeWithFileType) {
  // S_IFIFO should be ignored.
  ASSERT_NO_ERRNO(MqOpen(O_RDWR | O_CREAT | O_EXCL, 0777 | S_IFIFO, nullptr));
}

// Test mq_open(2) after mq_unlink(2).
TEST(MqTest, OpenAfterUnlink) {
  PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(
      MqOpen(O_RDWR | O_CREAT | O_EXCL, 0777, nullptr));

  ASSERT_NO_ERRNO(MqUnlink(queue.name()));
  EXPECT_THAT(MqOpen(queue.name(), O_RDWR), PosixErrorIs(ENOENT));
  ASSERT_NO_ERRNO(MqClose(queue.release()));
}

// Test using invalid args with mq_open.
TEST(MqTest, OpenInvalidArgs) {
  // Name must start with a slash.
  EXPECT_THAT(MqOpen("test", O_RDWR), PosixErrorIs(EINVAL));

  // Name can't contain more that one slash.
  EXPECT_THAT(MqOpen("/test/name", O_RDWR), PosixErrorIs(EACCES));

  // Both "." and ".." can't be used as queue names.
  EXPECT_THAT(MqOpen(".", O_RDWR), PosixErrorIs(EINVAL));
  EXPECT_THAT(MqOpen("..", O_RDWR), PosixErrorIs(EINVAL));

  // mq_attr's mq_maxmsg and mq_msgsize must be > 0.
  struct mq_attr attr;
  attr.mq_maxmsg = -1;
  attr.mq_msgsize = 10;

  EXPECT_THAT(MqOpen(O_RDWR | O_CREAT | O_EXCL, 0777, &attr),
              PosixErrorIs(EINVAL));

  attr.mq_maxmsg = 10;
  attr.mq_msgsize = -1;

  EXPECT_THAT(MqOpen(O_RDWR | O_CREAT | O_EXCL, 0777, &attr),
              PosixErrorIs(EINVAL));

  // Names should be shorter than NAME_MAX.
  char max[NAME_MAX + 3];
  max[0] = '/';
  for (size_t i = 1; i < NAME_MAX + 2; i++) {
    max[i] = 'a';
  }
  max[NAME_MAX + 2] = '\0';

  EXPECT_THAT(MqOpen(std::string(max), O_RDWR | O_CREAT | O_EXCL, 0777, &attr),
              PosixErrorIs(ENAMETOOLONG));
}

// Test creating a queue that already exists.
TEST(MqTest, CreateAlreadyExists) {
  PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(
      MqOpen(O_RDWR | O_CREAT | O_EXCL, 0777, nullptr));

  EXPECT_THAT(MqOpen(queue.name(), O_RDWR | O_CREAT | O_EXCL, 0777, nullptr),
              PosixErrorIs(EEXIST));
}

// Test opening a queue that doesn't exists.
TEST(MqTest, NoQueueExists) {
  // Choose a name to pass that's unlikely to exist if the test is run locally.
  EXPECT_THAT(MqOpen("/gvisor-mq-test-nonexistent-queue", O_RDWR),
              PosixErrorIs(ENOENT));
}

TEST(MqTest, UnlinkOtherUserQueue) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SETUID)));
  PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(
      MqOpen(O_RDWR | O_CREAT | O_EXCL, 0600, nullptr));

  // Change only this thread's credentials so the owner can clean up afterward.
  ScopedThread([&] {
    AutoCapability fowner(CAP_FOWNER, false);
    ASSERT_THAT(
        syscall(SYS_setresuid, -1, absl::GetFlag(FLAGS_scratch_uid), -1),
        SyscallSucceeds());
    EXPECT_THAT(MqUnlink(queue.name()), PosixErrorIs(EACCES));
  });
}

// Test trying to re-open a queue with invalid permissions.
TEST(MqTest, OpenNoAccess) {
  AutoCapability dacOverride(CAP_DAC_OVERRIDE, false);
  AutoCapability dacReadSearch(CAP_DAC_READ_SEARCH, false);
  PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(
      MqOpen(O_RDWR | O_CREAT | O_EXCL, 0000, nullptr));

  EXPECT_THAT(MqOpen(queue.name(), O_RDONLY), PosixErrorIs(EACCES));
  EXPECT_THAT(MqOpen(queue.name(), O_WRONLY), PosixErrorIs(EACCES));
  EXPECT_THAT(MqOpen(queue.name(), O_RDWR), PosixErrorIs(EACCES));
}

TEST(MqTest, OpenWithDacOverride) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_DAC_OVERRIDE)));
  AutoCapability dacReadSearch(CAP_DAC_READ_SEARCH, false);
  PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(
      MqOpen(O_RDWR | O_CREAT | O_EXCL, 0000, nullptr));

  for (int mode : {O_RDONLY, O_WRONLY, O_RDWR}) {
    FileDescriptor fd(mq_open(queue.name(), mode));
    ASSERT_THAT(fd.get(), SyscallSucceeds());
  }
}

TEST(MqTest, OpenWithDacReadSearch) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_DAC_READ_SEARCH)));
  PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(
      MqOpen(O_RDWR | O_CREAT | O_EXCL, 0000, nullptr));
  AutoCapability dacOverride(CAP_DAC_OVERRIDE, false);

  FileDescriptor fd(mq_open(queue.name(), O_RDONLY));
  ASSERT_THAT(fd.get(), SyscallSucceeds());
  for (int mode : {O_WRONLY, O_RDWR}) {
    FileDescriptor write_fd(mq_open(queue.name(), mode));
    EXPECT_THAT(write_fd.get(), SyscallFailsWithErrno(EACCES));
  }
}

// Test trying to re-open a read-only queue for write.
TEST(MqTest, OpenReadAccess) {
  AutoCapability dacOverride(CAP_DAC_OVERRIDE, false);
  AutoCapability dacReadSearch(CAP_DAC_READ_SEARCH, false);
  PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(
      MqOpen(O_RDWR | O_CREAT | O_EXCL, 0400, nullptr));

  EXPECT_THAT(MqOpen(queue.name(), O_WRONLY), PosixErrorIs(EACCES));
  EXPECT_NO_ERRNO(MqOpen(queue.name(), O_RDONLY));
  queue.release();
}

// Test trying to re-open a write-only queue for read.
TEST(MqTest, OpenWriteAccess) {
  AutoCapability dacOverride(CAP_DAC_OVERRIDE, false);
  AutoCapability dacReadSearch(CAP_DAC_READ_SEARCH, false);
  PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(
      MqOpen(O_RDWR | O_CREAT | O_EXCL, 0200, nullptr));

  EXPECT_THAT(MqOpen(queue.name(), O_RDONLY), PosixErrorIs(EACCES));
  EXPECT_NO_ERRNO(MqOpen(queue.name(), O_WRONLY));
  queue.release();
}

// Test changing IPC namespace.
TEST(MqTest, ChangeIpcNamespace) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  // When changing IPC namespaces, Linux doesn't invalidate or close the
  // previously opened file descriptions and allows operations to be performed
  // on them normally, until they're closed.
  //
  // To test this we create a new queue, use unshare(CLONE_NEWIPC) to change
  // into a new IPC namespace, and trying performing a read(2) on the queue.
  PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(
      MqOpen(O_RDWR | O_CREAT | O_EXCL, 0777, nullptr));

  // As mq_unlink(2) uses queue's name, it should fail after changing IPC
  // namespace. To clean the queue, we should unlink it now, this should not
  // cause a problem, as the queue persists until the last mq_close(2).
  ASSERT_NO_ERRNO(MqUnlink(queue.name()));

  ASSERT_THAT(unshare(CLONE_NEWIPC), SyscallSucceeds());

  const size_t msgSize = 60;
  char queueRead[msgSize];
  ASSERT_THAT(read(queue.fd(), &queueRead[0], msgSize - 1), SyscallSucceeds());

  ASSERT_NO_ERRNO(MqClose(queue.release()));

  // Unlinking should fail now after changing IPC namespace.
  EXPECT_THAT(MqUnlink(queue.name()), PosixErrorIs(ENOENT));
}

// Test mounting the mqueue filesystem.
TEST(MqTest, Mount) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(
      MqOpen(O_RDWR | O_CREAT | O_EXCL, 0777, nullptr));

  auto const dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  ASSERT_NO_ERRNO(Mount("none", dir.path(), "mqueue", 0, "", 0));
}

// Test mounting the mqueue filesystem to several places.
TEST(MqTest, MountSeveral) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));
  constexpr int numMounts = 3;

  // mountDirs should outlive mountCUs and queue so that its destructor succeeds
  // in unlinking the mountpoints and does not interfere with queue destruction.
  testing::TempPath mountDirs[numMounts];
  testing::Cleanup mountCUs[numMounts];
  PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(
      MqOpen(O_RDWR | O_CREAT | O_EXCL, 0777, nullptr));

  for (int i = 0; i < numMounts; ++i) {
    mountDirs[i] = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
    mountCUs[i] = ASSERT_NO_ERRNO_AND_VALUE(
        Mount("none", mountDirs[i].path(), "mqueue", 0, "", 0));
  }

  // Ensure that queue is visible from all mounts.
  for (int i = 0; i < numMounts; ++i) {
    ASSERT_NO_ERRNO(Stat(JoinPath(mountDirs[i].path(), queue.name())));
  }
}

// Test mounting mqueue and opening a queue as normal file.
TEST(MqTest, OpenAsFile) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(
      MqOpen(O_RDWR | O_CREAT | O_EXCL, 0777, nullptr));

  auto const dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto mnt =
      ASSERT_NO_ERRNO_AND_VALUE(Mount("none", dir.path(), "mqueue", 0, "", 0));

  // Open queue using open(2).
  auto fd = ASSERT_NO_ERRNO_AND_VALUE(
      Open(JoinPath(dir.path(), queue.name()), O_RDONLY));

  const size_t msgSize = 60;
  char queueRead[msgSize];
  queueRead[msgSize - 1] = '\0';

  ASSERT_THAT(read(fd.get(), &queueRead[0], msgSize - 1), SyscallSucceeds());

  std::string want(
      "QSIZE:0          NOTIFY:0     SIGNO:0     NOTIFY_PID:0     ");
  std::string got(queueRead);
  EXPECT_EQ(got, want);
}

// Test removing a queue using unlink(2).
TEST(MqTest, UnlinkAsFile) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_ADMIN)));

  PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(
      MqOpen(O_RDWR | O_CREAT | O_EXCL, 0777, nullptr));

  auto const dir = ASSERT_NO_ERRNO_AND_VALUE(TempPath::CreateDir());
  auto mnt =
      ASSERT_NO_ERRNO_AND_VALUE(Mount("none", dir.path(), "mqueue", 0, "", 0));

  ASSERT_NO_ERRNO(
      UnlinkAt(FileDescriptor(), JoinPath(dir.path(), queue.name()), 0));

  // Trying to unlink again should fail.
  EXPECT_THAT(MqUnlink(queue.name()), PosixErrorIs(ENOENT));
  queue.release();
}

// Test read(2) from an empty queue.
TEST(MqTest, ReadEmpty) {
  PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(
      MqOpen(O_RDWR | O_CREAT | O_EXCL, 0777, nullptr));

  const size_t msgSize = 60;
  char queueRead[msgSize];
  queueRead[msgSize - 1] = '\0';

  ASSERT_THAT(read(queue.fd(), &queueRead[0], msgSize - 1), SyscallSucceeds());

  std::string want(
      "QSIZE:0          NOTIFY:0     SIGNO:0     NOTIFY_PID:0     ");
  std::string got(queueRead);
  EXPECT_EQ(got, want);
}

// Test poll(2) on an empty queue.
TEST(MqTest, PollEmpty) {
  PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(
      MqOpen(O_RDWR | O_CREAT | O_EXCL, 0777, nullptr));

  struct pollfd pfd;
  pfd.fd = queue.fd();
  pfd.events = POLLOUT | POLLIN | POLLRDNORM | POLLWRNORM;

  ASSERT_THAT(poll(&pfd, 1, -1), SyscallSucceeds());
  ASSERT_EQ(pfd.revents, POLLOUT | POLLWRNORM);
}

// Default attributes of the queues that MqCreate creates.
constexpr long kMaxMsg = 4;
constexpr long kMsgSize = 16;

// MqCreate creates a new queue with the given access mode and flags, which
// holds up to kMaxMsg messages of up to kMsgSize bytes.
PosixErrorOr<PosixQueue> MqCreate(int oflag) {
  struct mq_attr attr = {};
  attr.mq_maxmsg = kMaxMsg;
  attr.mq_msgsize = kMsgSize;
  return MqOpen(oflag | O_CREAT | O_EXCL, 0777, &attr);
}

// MqCurmsgs returns the number of messages in the queue.
PosixErrorOr<long> MqCurmsgs(mqd_t fd) {
  struct mq_attr attr = {};
  if (mq_getattr(fd, &attr) == -1) {
    return PosixError(errno, "mq_getattr");
  }
  return attr.mq_curmsgs;
}

// Test that mq_receive(3) returns a message sent with mq_send(3).
TEST(MqTest, SendReceive) {
  PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(MqCreate(O_RDWR));

  constexpr char kMsg[] = "hello";
  ASSERT_THAT(mq_send(queue.fd(), kMsg, sizeof(kMsg), 3), SyscallSucceeds());
  EXPECT_THAT(MqCurmsgs(queue.fd()), IsPosixErrorOkAndHolds(1));

  std::vector<char> buf(kMsgSize);
  unsigned int prio = 0;
  ASSERT_THAT(mq_receive(queue.fd(), buf.data(), buf.size(), &prio),
              SyscallSucceedsWithValue(sizeof(kMsg)));
  EXPECT_EQ(prio, 3);
  EXPECT_STREQ(buf.data(), kMsg);
  EXPECT_THAT(MqCurmsgs(queue.fd()), IsPosixErrorOkAndHolds(0));
}

// Test that messages are received in order of decreasing priority, and that
// messages with the same priority are received in the order they were sent.
TEST(MqTest, ReceiveOrder) {
  struct mq_attr attr = {};
  attr.mq_maxmsg = 8;
  attr.mq_msgsize = kMsgSize;
  PosixQueue queue =
      ASSERT_NO_ERRNO_AND_VALUE(MqOpen(O_RDWR | O_CREAT | O_EXCL, 0777, &attr));

  const struct {
    char text;
    unsigned int prio;
  } kSent[] = {{'a', 1}, {'b', 5}, {'c', 1},
               {'d', 0}, {'e', 5}, {'f', MQ_PRIO_MAX - 1}};
  for (auto const& msg : kSent) {
    ASSERT_THAT(mq_send(queue.fd(), &msg.text, 1, msg.prio), SyscallSucceeds());
  }

  std::vector<char> buf(kMsgSize);
  for (char const want : std::string("fbeacd")) {
    SCOPED_TRACE(want);
    ASSERT_THAT(mq_receive(queue.fd(), buf.data(), buf.size(), nullptr),
                SyscallSucceedsWithValue(1));
    EXPECT_EQ(buf[0], want);
  }
}

// Test sending and receiving a message with no text.
TEST(MqTest, EmptyMessage) {
  PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(MqCreate(O_RDWR));

  ASSERT_THAT(mq_send(queue.fd(), "", 0, 0), SyscallSucceeds());
  EXPECT_THAT(MqCurmsgs(queue.fd()), IsPosixErrorOkAndHolds(1));

  std::vector<char> buf(kMsgSize);
  EXPECT_THAT(mq_receive(queue.fd(), buf.data(), buf.size(), nullptr),
              SyscallSucceedsWithValue(0));
}

// Test the message size limits of mq_send(3) and mq_receive(3).
TEST(MqTest, MessageSize) {
  PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(MqCreate(O_RDWR | O_NONBLOCK));
  std::vector<char> buf(kMsgSize + 1, 'x');

  // The buffer of mq_receive(3) must be large enough for a message of the
  // maximum size, even if the queue is empty or its messages are smaller.
  EXPECT_THAT(mq_receive(queue.fd(), buf.data(), kMsgSize - 1, nullptr),
              SyscallFailsWithErrno(EMSGSIZE));

  EXPECT_THAT(mq_send(queue.fd(), buf.data(), kMsgSize + 1, 0),
              SyscallFailsWithErrno(EMSGSIZE));
  EXPECT_THAT(MqCurmsgs(queue.fd()), IsPosixErrorOkAndHolds(0));

  ASSERT_THAT(mq_send(queue.fd(), buf.data(), 1, 0), SyscallSucceeds());
  EXPECT_THAT(mq_receive(queue.fd(), buf.data(), kMsgSize - 1, nullptr),
              SyscallFailsWithErrno(EMSGSIZE));
  EXPECT_THAT(MqCurmsgs(queue.fd()), IsPosixErrorOkAndHolds(1));
  EXPECT_THAT(mq_receive(queue.fd(), buf.data(), kMsgSize, nullptr),
              SyscallSucceedsWithValue(1));

  ASSERT_THAT(mq_send(queue.fd(), buf.data(), kMsgSize, 0), SyscallSucceeds());
  EXPECT_THAT(mq_receive(queue.fd(), buf.data(), buf.size(), nullptr),
              SyscallSucceedsWithValue(kMsgSize));
}

// Test that mq_send(3) rejects a priority of MQ_PRIO_MAX or more.
TEST(MqTest, SendInvalidPriority) {
  PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(MqCreate(O_RDWR));

  EXPECT_THAT(mq_send(queue.fd(), "x", 1, MQ_PRIO_MAX),
              SyscallFailsWithErrno(EINVAL));
  EXPECT_THAT(MqCurmsgs(queue.fd()), IsPosixErrorOkAndHolds(0));
}

// Test that mq_send(3) needs a queue open for writing, and mq_receive(3) a
// queue open for reading. These checks come before the message size checks.
TEST(MqTest, SendReceiveAccess) {
  std::vector<char> buf(kMsgSize + 1);

  PosixQueue read_only =
      ASSERT_NO_ERRNO_AND_VALUE(MqCreate(O_RDONLY | O_NONBLOCK));
  EXPECT_THAT(mq_send(read_only.fd(), buf.data(), 1, 0),
              SyscallFailsWithErrno(EBADF));
  EXPECT_THAT(mq_send(read_only.fd(), buf.data(), buf.size(), 0),
              SyscallFailsWithErrno(EBADF));

  PosixQueue write_only =
      ASSERT_NO_ERRNO_AND_VALUE(MqCreate(O_WRONLY | O_NONBLOCK));
  ASSERT_THAT(mq_send(write_only.fd(), buf.data(), 1, 0), SyscallSucceeds());
  EXPECT_THAT(mq_receive(write_only.fd(), buf.data(), buf.size(), nullptr),
              SyscallFailsWithErrno(EBADF));
  EXPECT_THAT(mq_receive(write_only.fd(), buf.data(), 1, nullptr),
              SyscallFailsWithErrno(EBADF));
  EXPECT_THAT(MqCurmsgs(write_only.fd()), IsPosixErrorOkAndHolds(1));
}

// Test the message queue system calls on file descriptors that are not
// message queues.
TEST(MqTest, NotAQueue) {
  FileDescriptor fd = ASSERT_NO_ERRNO_AND_VALUE(Open("/dev/null", O_RDWR));
  std::vector<char> buf(kMsgSize);
  struct mq_attr attr = {};

  for (int const bad_fd : {fd.get(), -1}) {
    SCOPED_TRACE(bad_fd);
    EXPECT_THAT(mq_send(bad_fd, buf.data(), 1, 0),
                SyscallFailsWithErrno(EBADF));
    EXPECT_THAT(mq_receive(bad_fd, buf.data(), buf.size(), nullptr),
                SyscallFailsWithErrno(EBADF));
    EXPECT_THAT(mq_getattr(bad_fd, &attr), SyscallFailsWithErrno(EBADF));
  }
}

// Test that mq_send(3) on a full queue and mq_receive(3) on an empty queue
// fail with EAGAIN if the queue is open with O_NONBLOCK.
TEST(MqTest, Nonblocking) {
  PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(MqCreate(O_RDWR | O_NONBLOCK));
  std::vector<char> buf(kMsgSize);

  EXPECT_THAT(mq_receive(queue.fd(), buf.data(), buf.size(), nullptr),
              SyscallFailsWithErrno(EAGAIN));
  for (int i = 0; i < kMaxMsg; i++) {
    ASSERT_THAT(mq_send(queue.fd(), "x", 1, 0), SyscallSucceeds());
  }
  EXPECT_THAT(mq_send(queue.fd(), "x", 1, 0), SyscallFailsWithErrno(EAGAIN));
  EXPECT_THAT(MqCurmsgs(queue.fd()), IsPosixErrorOkAndHolds(kMaxMsg));

  // A timeout does not make the call block.
  struct timespec const ts = absl::ToTimespec(absl::Now() + absl::Seconds(10));
  EXPECT_THAT(mq_timedsend(queue.fd(), "x", 1, 0, &ts),
              SyscallFailsWithErrno(EAGAIN));
}

// The clock that the test reads may be slightly behind the clock that ends
// the wait.
constexpr absl::Duration kClockSlack = absl::Milliseconds(5);

// Test that mq_timedsend(3) on a full queue and mq_timedreceive(3) on an
// empty queue fail with ETIMEDOUT at the deadline.
TEST(MqTest, Timeout) {
  struct mq_attr attr = {};
  attr.mq_maxmsg = 1;
  attr.mq_msgsize = kMsgSize;
  PosixQueue queue =
      ASSERT_NO_ERRNO_AND_VALUE(MqOpen(O_RDWR | O_CREAT | O_EXCL, 0777, &attr));
  std::vector<char> buf(kMsgSize);
  struct timespec const past = {};

  EXPECT_THAT(
      mq_timedreceive(queue.fd(), buf.data(), buf.size(), nullptr, &past),
      SyscallFailsWithErrno(ETIMEDOUT));
  absl::Time deadline = absl::Now() + absl::Milliseconds(50);
  struct timespec ts = absl::ToTimespec(deadline);
  EXPECT_THAT(mq_timedreceive(queue.fd(), buf.data(), buf.size(), nullptr, &ts),
              SyscallFailsWithErrno(ETIMEDOUT));
  EXPECT_GE(absl::Now(), deadline - kClockSlack);

  ASSERT_THAT(mq_send(queue.fd(), "x", 1, 0), SyscallSucceeds());
  EXPECT_THAT(mq_timedsend(queue.fd(), "y", 1, 0, &past),
              SyscallFailsWithErrno(ETIMEDOUT));
  deadline = absl::Now() + absl::Milliseconds(50);
  ts = absl::ToTimespec(deadline);
  EXPECT_THAT(mq_timedsend(queue.fd(), "y", 1, 0, &ts),
              SyscallFailsWithErrno(ETIMEDOUT));
  EXPECT_GE(absl::Now(), deadline - kClockSlack);

  // A deadline in the past does not matter if the call does not block.
  EXPECT_THAT(
      mq_timedreceive(queue.fd(), buf.data(), buf.size(), nullptr, &past),
      SyscallSucceedsWithValue(1));
  EXPECT_EQ(buf[0], 'x');
  EXPECT_THAT(mq_timedsend(queue.fd(), "y", 1, 0, &past), SyscallSucceeds());
}

// Test that mq_timedsend(3) and mq_timedreceive(3) check the timeout even if
// they do not block.
TEST(MqTest, InvalidTimeout) {
  PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(MqCreate(O_RDWR));
  std::vector<char> buf(kMsgSize);
  ASSERT_THAT(mq_send(queue.fd(), "x", 1, 0), SyscallSucceeds());

  for (struct timespec const& ts :
       {timespec{0, -1}, timespec{0, 1000000000}, timespec{-1, 0}}) {
    SCOPED_TRACE(absl::StrFormat("{%d, %d}", ts.tv_sec, ts.tv_nsec));
    EXPECT_THAT(mq_timedsend(queue.fd(), "y", 1, 0, &ts),
                SyscallFailsWithErrno(EINVAL));
    EXPECT_THAT(
        mq_timedreceive(queue.fd(), buf.data(), buf.size(), nullptr, &ts),
        SyscallFailsWithErrno(EINVAL));
  }

  auto const bad_ts = reinterpret_cast<struct timespec const*>(1);
  EXPECT_THAT(mq_timedsend(queue.fd(), "y", 1, 0, bad_ts),
              SyscallFailsWithErrno(EFAULT));
  EXPECT_THAT(
      mq_timedreceive(queue.fd(), buf.data(), buf.size(), nullptr, bad_ts),
      SyscallFailsWithErrno(EFAULT));
  EXPECT_THAT(MqCurmsgs(queue.fd()), IsPosixErrorOkAndHolds(1));
}

// Test that mq_timedsend(2) and mq_timedreceive(2) fail with EFAULT for a bad
// message buffer. mq_timedreceive(2) removes the message from the queue in
// this case.
TEST(MqTest, BadBuffer) {
  PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(MqCreate(O_RDWR | O_NONBLOCK));

  EXPECT_THAT(syscall(SYS_mq_timedsend, queue.fd(), nullptr, 1, 0, nullptr),
              SyscallFailsWithErrno(EFAULT));
  EXPECT_THAT(MqCurmsgs(queue.fd()), IsPosixErrorOkAndHolds(0));

  ASSERT_THAT(mq_send(queue.fd(), "x", 1, 0), SyscallSucceeds());
  EXPECT_THAT(syscall(SYS_mq_timedreceive, queue.fd(), nullptr, kMsgSize,
                      nullptr, nullptr),
              SyscallFailsWithErrno(EFAULT));
  EXPECT_THAT(MqCurmsgs(queue.fd()), IsPosixErrorOkAndHolds(0));

  // A bad priority pointer fails before the message is copied out.
  ASSERT_THAT(mq_send(queue.fd(), "x", 1, 0), SyscallSucceeds());
  std::vector<char> buf(kMsgSize, '.');
  EXPECT_THAT(syscall(SYS_mq_timedreceive, queue.fd(), buf.data(), buf.size(),
                      reinterpret_cast<unsigned int*>(1), nullptr),
              SyscallFailsWithErrno(EFAULT));
  EXPECT_EQ(buf[0], '.');
  EXPECT_THAT(MqCurmsgs(queue.fd()), IsPosixErrorOkAndHolds(0));
}

// Test that a blocked mq_timedreceive(3) returns a message that another
// thread sends before the deadline.
TEST(MqTest, TimedReceiveBlocksUntilSend) {
  PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(MqCreate(O_RDWR));
  const mqd_t fd = queue.fd();

  ScopedThread sender([fd] {
    absl::SleepFor(absl::Milliseconds(100));
    EXPECT_THAT(mq_send(fd, "x", 1, 0), SyscallSucceeds());
  });
  std::vector<char> buf(kMsgSize);
  struct timespec const ts = absl::ToTimespec(absl::Now() + absl::Seconds(60));
  EXPECT_THAT(mq_timedreceive(fd, buf.data(), buf.size(), nullptr, &ts),
              SyscallSucceedsWithValue(1));
  EXPECT_EQ(buf[0], 'x');
}

// Test that a blocked mq_receive(3) returns a message that another thread
// sends.
TEST(MqTest, ReceiveBlocksUntilSend) {
  PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(MqCreate(O_RDWR));
  const mqd_t fd = queue.fd();

  ScopedThread sender([fd] {
    absl::SleepFor(absl::Milliseconds(100));
    EXPECT_THAT(mq_send(fd, "x", 1, 2), SyscallSucceeds());
  });
  std::vector<char> buf(kMsgSize);
  unsigned int prio = 0;
  EXPECT_THAT(mq_receive(fd, buf.data(), buf.size(), &prio),
              SyscallSucceedsWithValue(1));
  EXPECT_EQ(buf[0], 'x');
  EXPECT_EQ(prio, 2);
}

// Test that a blocked mq_send(3) on a full queue sends its message after
// another thread receives a message.
TEST(MqTest, SendBlocksUntilReceive) {
  struct mq_attr attr = {};
  attr.mq_maxmsg = 1;
  attr.mq_msgsize = kMsgSize;
  PosixQueue queue =
      ASSERT_NO_ERRNO_AND_VALUE(MqOpen(O_RDWR | O_CREAT | O_EXCL, 0777, &attr));
  const mqd_t fd = queue.fd();
  ASSERT_THAT(mq_send(fd, "a", 1, 0), SyscallSucceeds());

  ScopedThread receiver([fd] {
    absl::SleepFor(absl::Milliseconds(100));
    std::vector<char> buf(kMsgSize);
    EXPECT_THAT(mq_receive(fd, buf.data(), buf.size(), nullptr),
                SyscallSucceedsWithValue(1));
    EXPECT_EQ(buf[0], 'a');
  });
  EXPECT_THAT(mq_send(fd, "b", 1, 0), SyscallSucceeds());
  receiver.Join();

  std::vector<char> buf(kMsgSize);
  EXPECT_THAT(mq_receive(fd, buf.data(), buf.size(), nullptr),
              SyscallSucceedsWithValue(1));
  EXPECT_EQ(buf[0], 'b');
}

// Test that a signal interrupts a blocked mq_receive(3), which fails with
// EINTR if the signal handler does not use SA_RESTART.
TEST(MqTest, ReceiveInterrupted) {
  PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(MqCreate(O_RDWR));
  struct sigaction sa = {};
  sa.sa_handler = +[](int) {};
  auto const cleanup = ASSERT_NO_ERRNO_AND_VALUE(ScopedSigaction(SIGUSR1, sa));

  const pid_t tid = syscall(SYS_gettid);
  std::atomic<bool> done(false);
  ScopedThread signaler([&] {
    // A signal that arrives before mq_receive(3) blocks does not interrupt
    // it, so send signals until it returns.
    while (!done.load()) {
      EXPECT_THAT(syscall(SYS_tgkill, getpid(), tid, SIGUSR1),
                  SyscallSucceeds());
      absl::SleepFor(absl::Milliseconds(10));
    }
  });
  std::vector<char> buf(kMsgSize);
  EXPECT_THAT(mq_receive(queue.fd(), buf.data(), buf.size(), nullptr),
              SyscallFailsWithErrno(EINTR));
  done.store(true);
}

// Test that a blocked mq_receive(3) continues after a signal handler that
// uses SA_RESTART.
TEST(MqTest, ReceiveRestarted) {
  PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(MqCreate(O_RDWR));
  const mqd_t fd = queue.fd();
  struct sigaction sa = {};
  sa.sa_handler = +[](int) {};
  sa.sa_flags = SA_RESTART;
  auto const cleanup = ASSERT_NO_ERRNO_AND_VALUE(ScopedSigaction(SIGUSR1, sa));

  const pid_t tid = syscall(SYS_gettid);
  ScopedThread sender([fd, tid] {
    for (int i = 0; i < 5; i++) {
      absl::SleepFor(absl::Milliseconds(20));
      EXPECT_THAT(syscall(SYS_tgkill, getpid(), tid, SIGUSR1),
                  SyscallSucceeds());
    }
    EXPECT_THAT(mq_send(fd, "x", 1, 0), SyscallSucceeds());
  });
  std::vector<char> buf(kMsgSize);
  EXPECT_THAT(mq_receive(fd, buf.data(), buf.size(), nullptr),
              SyscallSucceedsWithValue(1));
}

// Test mq_getattr(3) and mq_setattr(3).
TEST(MqTest, GetSetAttr) {
  struct mq_attr attr = {};
  attr.mq_maxmsg = 3;
  attr.mq_msgsize = 32;
  PosixQueue queue =
      ASSERT_NO_ERRNO_AND_VALUE(MqOpen(O_RDWR | O_CREAT | O_EXCL, 0777, &attr));
  ASSERT_THAT(mq_send(queue.fd(), "a", 1, 0), SyscallSucceeds());
  ASSERT_THAT(mq_send(queue.fd(), "b", 1, 0), SyscallSucceeds());

  struct mq_attr got = {};
  ASSERT_THAT(mq_getattr(queue.fd(), &got), SyscallSucceeds());
  EXPECT_EQ(got.mq_flags, 0);
  EXPECT_EQ(got.mq_maxmsg, 3);
  EXPECT_EQ(got.mq_msgsize, 32);
  EXPECT_EQ(got.mq_curmsgs, 2);

  // mq_setattr(3) changes only mq_flags, and returns the old attributes.
  struct mq_attr set = {};
  set.mq_flags = O_NONBLOCK;
  set.mq_maxmsg = 100;
  set.mq_msgsize = 100;
  set.mq_curmsgs = 100;
  struct mq_attr old = {};
  ASSERT_THAT(mq_setattr(queue.fd(), &set, &old), SyscallSucceeds());
  EXPECT_EQ(old.mq_flags, 0);
  EXPECT_EQ(old.mq_maxmsg, 3);
  EXPECT_EQ(old.mq_msgsize, 32);
  EXPECT_EQ(old.mq_curmsgs, 2);

  ASSERT_THAT(mq_getattr(queue.fd(), &got), SyscallSucceeds());
  EXPECT_EQ(got.mq_flags, O_NONBLOCK);
  EXPECT_EQ(got.mq_maxmsg, 3);
  EXPECT_EQ(got.mq_msgsize, 32);
  EXPECT_EQ(got.mq_curmsgs, 2);
  int flags = 0;
  ASSERT_THAT(flags = fcntl(queue.fd(), F_GETFL), SyscallSucceeds());
  EXPECT_EQ(flags & O_NONBLOCK, O_NONBLOCK);

  std::vector<char> buf(32);
  ASSERT_THAT(mq_receive(queue.fd(), buf.data(), buf.size(), nullptr),
              SyscallSucceeds());
  ASSERT_THAT(mq_receive(queue.fd(), buf.data(), buf.size(), nullptr),
              SyscallSucceeds());
  EXPECT_THAT(mq_receive(queue.fd(), buf.data(), buf.size(), nullptr),
              SyscallFailsWithErrno(EAGAIN));

  set.mq_flags = 0;
  ASSERT_THAT(mq_setattr(queue.fd(), &set, nullptr), SyscallSucceeds());
  ASSERT_THAT(mq_getattr(queue.fd(), &got), SyscallSucceeds());
  EXPECT_EQ(got.mq_flags, 0);
  ASSERT_THAT(flags = fcntl(queue.fd(), F_GETFL), SyscallSucceeds());
  EXPECT_EQ(flags & O_NONBLOCK, 0);
}

// Test the errors of mq_getattr(3) and mq_setattr(3).
TEST(MqTest, GetSetAttrErrors) {
  PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(MqCreate(O_RDWR));

  struct mq_attr set = {};
  set.mq_flags = O_NONBLOCK | O_APPEND;
  EXPECT_THAT(mq_setattr(queue.fd(), &set, nullptr),
              SyscallFailsWithErrno(EINVAL));
  // The flags are checked before the file descriptor.
  EXPECT_THAT(mq_setattr(-1, &set, nullptr), SyscallFailsWithErrno(EINVAL));

  auto const bad_attr = reinterpret_cast<struct mq_attr*>(1);
  EXPECT_THAT(mq_setattr(queue.fd(), bad_attr, nullptr),
              SyscallFailsWithErrno(EFAULT));
  EXPECT_THAT(mq_getattr(queue.fd(), bad_attr), SyscallFailsWithErrno(EFAULT));

  struct mq_attr got = {};
  ASSERT_THAT(mq_getattr(queue.fd(), &got), SyscallSucceeds());
  EXPECT_EQ(got.mq_flags, 0);
}

// Test that mq_open(3) sets the O_NONBLOCK file status flag only if it is in
// oflag.
TEST(MqTest, OpenNonblock) {
  for (int const nonblock : {0, O_NONBLOCK}) {
    SCOPED_TRACE(nonblock);
    PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(MqCreate(O_RDWR | nonblock));
    int flags = 0;
    ASSERT_THAT(flags = fcntl(queue.fd(), F_GETFL), SyscallSucceeds());
    EXPECT_EQ(flags & O_NONBLOCK, nonblock);
    struct mq_attr got = {};
    ASSERT_THAT(mq_getattr(queue.fd(), &got), SyscallSucceeds());
    EXPECT_EQ(got.mq_flags, nonblock);
  }
}

// Test that fcntl(2) F_SETFL with O_NONBLOCK makes the queue nonblocking.
TEST(MqTest, FcntlNonblock) {
  PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(MqCreate(O_RDWR));
  ASSERT_THAT(fcntl(queue.fd(), F_SETFL, O_NONBLOCK), SyscallSucceeds());

  struct mq_attr got = {};
  ASSERT_THAT(mq_getattr(queue.fd(), &got), SyscallSucceeds());
  EXPECT_EQ(got.mq_flags, O_NONBLOCK);
  std::vector<char> buf(kMsgSize);
  EXPECT_THAT(mq_receive(queue.fd(), buf.data(), buf.size(), nullptr),
              SyscallFailsWithErrno(EAGAIN));
}

// Test poll(2) on a queue with messages, and on a full queue.
TEST(MqTest, PollMessages) {
  struct mq_attr attr = {};
  attr.mq_maxmsg = 2;
  attr.mq_msgsize = kMsgSize;
  PosixQueue queue =
      ASSERT_NO_ERRNO_AND_VALUE(MqOpen(O_RDWR | O_CREAT | O_EXCL, 0777, &attr));

  struct pollfd pfd = {};
  pfd.fd = queue.fd();
  pfd.events = POLLOUT | POLLIN | POLLRDNORM | POLLWRNORM;

  ASSERT_THAT(mq_send(queue.fd(), "x", 1, 0), SyscallSucceeds());
  ASSERT_THAT(poll(&pfd, 1, 0), SyscallSucceedsWithValue(1));
  EXPECT_EQ(pfd.revents, POLLIN | POLLRDNORM | POLLOUT | POLLWRNORM);

  ASSERT_THAT(mq_send(queue.fd(), "x", 1, 0), SyscallSucceeds());
  ASSERT_THAT(poll(&pfd, 1, 0), SyscallSucceedsWithValue(1));
  EXPECT_EQ(pfd.revents, POLLIN | POLLRDNORM);
}

// Test that read(2) reports the total size of the messages in the queue.
TEST(MqTest, ReadQsize) {
  PosixQueue queue = ASSERT_NO_ERRNO_AND_VALUE(MqCreate(O_RDWR));
  ASSERT_THAT(mq_send(queue.fd(), "hello", 5, 1), SyscallSucceeds());
  ASSERT_THAT(mq_send(queue.fd(), "goodbye", 7, 0), SyscallSucceeds());

  // Each step reads the queue size, then receives the message with the
  // highest priority.
  const struct {
    int qsize;
    int received;
  } kSteps[] = {{12, 5}, {7, 7}};
  std::vector<char> buf(128);
  for (auto const& step : kSteps) {
    SCOPED_TRACE(step.qsize);
    int n = 0;
    ASSERT_THAT(n = pread(queue.fd(), buf.data(), buf.size(), 0),
                SyscallSucceeds());
    EXPECT_EQ(
        std::string(buf.data(), n),
        absl::StrFormat("QSIZE:%-10d NOTIFY:%-5d SIGNO:%-5d NOTIFY_PID:%-6d\n",
                        step.qsize, 0, 0, 0));
    ASSERT_THAT(mq_receive(queue.fd(), buf.data(), kMsgSize, nullptr),
                SyscallSucceedsWithValue(step.received));
  }
}

// Test that mq_open(3) rejects a maximum message size above 16 MiB, even with
// CAP_SYS_RESOURCE.
TEST(MqTest, OpenMsgsizeHardLimit) {
  SKIP_IF(!ASSERT_NO_ERRNO_AND_VALUE(HaveCapability(CAP_SYS_RESOURCE)));

  struct mq_attr attr = {};
  attr.mq_maxmsg = 1;
  attr.mq_msgsize = (16 << 20) + 1;
  EXPECT_THAT(MqOpen(O_RDWR | O_CREAT | O_EXCL, 0777, &attr),
              PosixErrorIs(EINVAL));
}

}  // namespace
}  // namespace testing
}  // namespace gvisor
