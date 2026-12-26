# worker_pool.py -- worker processes, any of which can crash
#
# This file is part of btcrecover.
#
# btcrecover is free software: you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# as published by the Free Software Foundation; either version
# 2 of the License, or (at your option) any later version.
#
# btcrecover is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see http://www.gnu.org/licenses/

"""A pool of worker processes which doesn't lose any work if some of them crash.

If a process of a multiprocessing.Pool dies (e.g. because of a bug in a GPU
driver, or because Linux ends it to free some memory), the pool starts a new one,
but the result of its task never arrives, so the search would wait for it
forever. If it was just using one of the queues, all of the others are blocked too.
If new processes can't start at all, the pool keeps trying this endlessly.

This pool has the same structure (all workers take their tasks from the same pipe,
and write their results to another one), with these differences:

* Every worker notes in shared memory what it's working on.
* If one of them dies, all of them are replaced, because it's unknown in which
  state the pipes and locks are. All tasks without a result are done again.
* A task during which workers have died twice is done step by step, to find out
  which of its items is the reason. Only this item is left out.
* If some workers can't be started, the others continue without them. If none can
  be started, the main process does all of the work.
"""

import collections
import contextlib
import multiprocessing
import multiprocessing.connection
import multiprocessing.context
import os
import pickle
import signal
import sys
import threading
import time

from .safe_output import safe_print

TASKS_PER_WORKER = 4        # how many of them are in the pipe or in progress
CRASHES_BEFORE_STEPS = 2    # after this many, a task is done step by step
MAX_CRASHING_ITEMS = 10     # of a single task
MAX_USELESS_RESTARTS = 10   # in a row, without completing any task (or a part of it) in between
FREQUENT_CRASHES = 600      # if the last crash was less than this many seconds ago, use fewer workers
MATCH_TIMEOUT = 60          # once a match is known, wait this many seconds for the tasks before it
CHECK_INTERVAL = 5          # how often to check if there is a problem, if there are no results
EXIT_TIMEOUT = 5
START_TIMEOUT = 180         # if none of the workers is ready after this many seconds, something blocks them
PARALLEL_STARTS = 4
PARENT_CHECK_INTERVAL = 30  # how often a waiting worker checks if the main process has ended

# The states of a worker
STARTING, RUNNING = range(2)
# Kinds of messages from a worker
READY, INITIALIZATION_ERROR, RESULT, TASK_ERROR = range(4)


class PoolError(RuntimeError):
    """The work can't be continued; the message is the reason why"""


class InitializationError(RuntimeError):
    """The initializer has raised an error in all of the workers; the message describes it"""


class Result(collections.namedtuple("Result", "value lost_items is_in_order")):
    """The result of a task

    value       -- what the function has returned
    lost_items  -- tuples of (index, item, reason) for the items of the task which have crashed a worker
    is_in_order -- False if there are earlier tasks which haven't been completed (only possible for a match)
    """


class _Task:
    def __init__(self, items):
        self.items = items
        self.crashes = 0
        self.by_steps = False
        self.lost_items = {}


def describe_exit_code(code):
    if code is None:
        return "unknown reason"
    if code < 0:
        try:
            name = signal.Signals(-code).name
        except ValueError:
            name = "signal {}".format(-code)
        return name + (", maybe because there wasn't enough memory" if name == "SIGKILL" else "")
    return "exit code {}".format(hex(code) if code > 255 else code)


################################### In the worker processes ###################################

def _run_worker(_start_note, index, is_restarted, functions, initargs, task_reader, task_lock, result_writer,
                result_lock, states, current_tasks, current_items, connections_to_close):
    function, function_by_steps, initializer = functions
    # These belong to the main process; if a copy of them stayed open here, it wouldn't be noticed when that has ended
    for connection in connections_to_close:
        connection.close()
    signal.signal(signal.SIGINT, signal.SIG_IGN)  # the main process handles it
    signal.signal(signal.SIGTERM, signal.SIG_DFL)

    @contextlib.contextmanager
    def acquired(lock):
        # If the main process has been killed together with the worker which has this lock, it's never released
        while not lock.acquire(timeout=PARENT_CHECK_INTERVAL):
            if not multiprocessing.parent_process().is_alive():
                os._exit(1)
        try:
            yield
        finally:
            lock.release()

    def send(*message):
        data = pickle.dumps(message)
        with acquired(result_lock):
            try:
                result_writer.send_bytes(data)
            except OSError:  # the main process has ended
                os._exit(1)

    try:
        initializer(*initargs, is_restarted)
    except Exception as e:
        states[index] = RUNNING  # (because it's going to use the lock)
        send(INITIALIZATION_ERROR, index, str(e))
        return
    states[index] = RUNNING
    send(READY, index, None)

    def report_item(i):
        current_items[index] = i

    while True:
        try:
            with acquired(task_lock):
                data = task_reader.recv_bytes()
        except (EOFError, OSError):  # the main process has ended
            return
        number, items, by_steps, items_to_skip = pickle.loads(data)
        if number is None:
            return
        report_item(-1)
        current_tasks[index] = number
        try:
            value = function_by_steps(items, items_to_skip, report_item) if by_steps else function(items)
        except (Exception, SystemExit) as e:
            try:
                send(TASK_ERROR, number, e)
            except Exception:  # it can't be pickled
                send(TASK_ERROR, number, RuntimeError("{}: {}".format(type(e).__name__, e)))
        else:
            send(RESULT, number, value)
        current_tasks[index] = -1


################################### In the main process ###################################

class _StartNote:
    """Notes the object which represents a new process while the arguments for it are pickled

    Process.start() usually waits until the process has read them, and Process.kill() can't be used before that. But
    if such a process was left alone, it would write a traceback about incomplete data once the main process ends.
    """

    def __init__(self, starting, index):
        self._starting = starting
        self._index = index

    def __reduce__(self):
        self._starting[self._index] = multiprocessing.context.get_spawning_popen()
        return int, ()  # (the worker doesn't need it)


class _Generation:
    """A set of workers with their pipes; it's replaced as a whole"""

    def __init__(self, context, count, is_restarted, functions, initargs):
        self.count = count
        self.start_time = time.monotonic()
        self.initialization_errors = []
        self.start_error = None  # why some of the workers couldn't be started
        self.connection_error = None
        self.crashed = []        # tuples of (index, exit code)
        self.processes = {}      # index -> Process
        self._starting = {}      # the same for those which are still reading their arguments, see _StartNote
        self._ended_too_early = 0
        self._has_start_error = False
        self._is_closing = False
        self._must_not_start = False
        self._indexes_to_start = iter(range(count))
        self._lock = threading.Lock()
        self._end_lock = threading.Lock()

        # This tells the main thread that all of the workers have ended. It can't be recognized reliably by a pipe
        # which is closed: on Windows, if a new process ends too early, this process still has a handle for it.
        self.end_reader, self._end_writer = context.Pipe(duplex=False)
        self._task_reader, self.task_writer = context.Pipe(duplex=False)
        self.result_reader, self._result_writer = context.Pipe(duplex=False)
        self.states = context.RawArray("b", [STARTING] * count)
        self.current_tasks = context.RawArray("q", [-1] * count)
        self.current_items = context.RawArray("q", [-1] * count)
        locks = context.Lock(), context.Lock()
        is_forked = context.get_start_method() == "fork"
        # (with other methods, the workers don't get a copy of the ends which belong to the main process)
        to_close = (self.task_writer, self.result_reader) if is_forked else ()

        def create_process(index):
            # (the note must be the first one, because writing any of the others might have to wait)
            return context.Process(target=_run_worker, daemon=True, args=(
                _StartNote(self._starting, index), index, is_restarted, functions, initargs, self._task_reader,
                locks[0], self._result_writer, locks[1], self.states, self.current_tasks, self.current_items,
                to_close))

        # Usually, start() waits until the new process has read its arguments. This takes a while, and it could take
        # forever if the process is blocked, so don't wait for it here. But forking is quick, and it must be done
        # before there are any threads.
        self._create_process = create_process
        self._starters = []
        if is_forked:
            self._start_processes()
        else:
            for _ in range(min(count, PARALLEL_STARTS)):
                starter = threading.Thread(target=self._start_processes, name="worker_starter", daemon=True)
                self._starters.append(starter)
                starter.start()
        self._watcher = threading.Thread(target=self._watch, name="worker_watcher", daemon=True)
        self._watcher.start()

    def _start_processes(self):
        while True:
            with self._lock:
                index = next(self._indexes_to_start, None)
                if index is None or self._must_not_start:
                    return
            try:
                process = self._create_process(index)
                process.start()
            except Exception as e:  # there probably aren't enough resources, so don't try to start any more
                if not self._must_not_start:  # (otherwise, it might just be the result of _end_starting())
                    self.start_error = e
                    self._has_start_error = True
                    self._must_not_start = True
                with self._lock:
                    self._starting.pop(index, None)
                return
            with self._lock:
                self.processes[index] = process
                self._starting.pop(index, None)

    @property
    def is_starting(self):
        return any(starter.is_alive() for starter in self._starters)

    @property
    def start_failures(self):
        """How many workers couldn't be started, as far as it's known"""
        failures = self._ended_too_early
        if self._has_start_error and not self.is_starting:
            failures += self.count - len(self.processes)
        return failures

    @property
    def has_started(self):
        """Is there any worker which has been initialized?"""
        return any(state == RUNNING for state in self.states)

    def _watch(self):
        try:
            self._wait_for_crash()
        finally:
            self._end_all()
            self._end_writer.send_bytes(b"end")

    def _wait_for_crash(self):
        """Wait until all of the workers have ended, or any of them has crashed"""
        ended = set()
        while not self._is_closing:
            is_starting = self.is_starting  # (check this first)
            with self._lock:
                remaining = {index: process for index, process in self.processes.items() if index not in ended}
            if not remaining and not is_starting:
                return
            if remaining:
                try:
                    multiprocessing.connection.wait(
                        [process.sentinel for process in remaining.values()], 0.1 if is_starting else None)
                except OSError:
                    if not self._is_closing:  # (otherwise, _end_starting() might have just closed one of them)
                        raise
            else:
                time.sleep(0.02)
            if self._is_closing:
                return
            for index, process in remaining.items():
                code = process.exitcode
                if code is None:
                    continue
                ended.add(index)
                if self.states[index] == STARTING:
                    # It hasn't used the pipes or the locks yet, so this doesn't affect the others
                    self._ended_too_early += 1
                    self.start_error = self.start_error or describe_exit_code(code)
                elif code != 0:  # (it's 0 after an error of the initializer)
                    self.crashed.append((index, code))
            if self.crashed:
                return

    def _end_starting(self):
        """End the workers which are still reading their arguments, and usually also the threads that wait for them"""
        deadline = time.monotonic() + EXIT_TIMEOUT
        while time.monotonic() < deadline:
            remaining = sum(starter.is_alive() for starter in self._starters)  # (count them first)
            with self._lock:
                starting = list(self._starting.values())
            for process in starting:
                try:
                    process.kill()
                    if process.poll() is not None:
                        # On Windows, this process also has a handle for the other end of the pipe, so its thread
                        # would still wait. Some versions of Python for Linux do the same, but this can't be changed.
                        process.close()
                        remaining -= 1
                except (AttributeError, OSError):  # it doesn't exist yet
                    pass
            if remaining <= 0:
                return
            time.sleep(0.02)

    def _end_all(self):
        """End all of the workers, but wait at most a few seconds for each step: if one of them is blocked by a
        driver, or while it's starting, it must not block the main process as well"""
        self._must_not_start = True
        with self._end_lock:  # (the main thread and the watcher can do this at the same time)
            self._end_starting()
            with self._lock:
                processes = list(self.processes.values())
            for process in processes:
                if process.exitcode is None:
                    process.kill()
            deadline = time.monotonic() + EXIT_TIMEOUT
            for process in processes:
                process.join(max(deadline - time.monotonic(), 0))
            # If a worker was just writing to this pipe, reading the rest of it must not wait
            self._result_writer.close()

    def receive(self, timeout=None):
        """Return a message from a worker, b"" after the timeout, or None if all of them have ended"""
        try:
            if not self.result_reader.poll():
                ready = multiprocessing.connection.wait([self.result_reader, self.end_reader], timeout)
                if self.result_reader not in ready:
                    return None if ready else b""
            return self.result_reader.recv_bytes()
        except InterruptedError:
            # On Windows, Ctrl-C interrupts this. Usually, Python raises a KeyboardInterrupt by itself, except if it
            # has already done so in a place where exceptions are ignored, or if there is a different handler.
            if signal.getsignal(signal.SIGINT) is signal.default_int_handler:
                raise KeyboardInterrupt from None
            return b""
        except (EOFError, OSError) as e:
            self.connection_error = e
            return None

    def give_up_starting(self):
        """Call this if none of the workers gets ready"""
        self.start_error = "they are blocked"
        self._ended_too_early = len(self.processes)
        self.close(wait=False)

    def unblock_feeder(self):
        """Once all of the workers have ended, read what's sent to them, so that writing it doesn't wait for them"""
        try:
            while self._task_reader.poll(0.01):
                if sys.platform == "win32":
                    self._task_reader.recv_bytes()
                else:  # there might only be a part of a message left
                    os.read(self._task_reader.fileno(), 65536)
        except (EOFError, OSError):
            pass

    def close(self, wait):
        """End all of the workers

        wait -- if they have nothing left to do, let them end on their own
        """
        self._must_not_start = True
        if wait and not self.is_starting:
            with self._lock:
                processes = list(self.processes.values())
            try:
                for _ in processes:
                    self.task_writer.send_bytes(pickle.dumps((None, None, None, None)))
            except (OSError, ValueError):
                pass
            deadline = time.monotonic() + EXIT_TIMEOUT
            for process in processes:
                process.join(max(deadline - time.monotonic(), 0))
        self._is_closing = True
        self._end_all()  # (this also wakes up the watcher)
        self.wait_for_end()

    def wait_for_end(self):
        """Wait until all of the workers have ended. This is only called if it has already happened, or will soon."""
        self._watcher.join(3 * EXIT_TIMEOUT)


class WorkerPool:
    """Calls a function for many tasks (lists of items) in several processes.

    count             -- the number of processes
    function          -- called with a task
    function_by_steps -- called instead if a task has crashed a worker: function(items, items_to_skip, report_item).
                         It must call report_item(index) before each of the items, and leave out some of them.
    initializer       -- called at the start of each process with the initargs, and whether it's a replacement
                         after a crash
    is_match          -- tells for the result of a function if it's what we've been looking for

    An OSError, RuntimeError or ImportError is raised if this isn't possible on this system.
    """

    def __init__(self, count, function, function_by_steps, initializer, initargs, is_match=lambda result: False):
        self._function = function
        self._functions = function, function_by_steps, initializer
        self._initargs = initargs
        self._is_match = is_match
        self._count = count
        # All of these are protected by _changed, which is notified if the feeder might have to do something
        self._changed = threading.Condition()
        self._unfinished = {}                   # number of the task -> _Task
        self._to_send = collections.deque()  # numbers of the tasks which have to be done again
        self._generation = None
        self._no_more_tasks = False
        self._task_error = None                 # an exception while a task was generated
        self._feeder_error = None               # an unexpected exception in the feeder
        self._is_stopped = False
        self._sending_to = None                 # the _Generation that the feeder might be waiting for

        self._match = None  # (number of the task, its Result)
        self._last_crash = None
        self._useless_restarts = 0
        self._has_progress = False
        self._announced_start_failures = 0
        self._generation = _Generation(multiprocessing.get_context(), count, False, self._functions, initargs)

    ##### The thread which generates the tasks, and sends them to the workers

    def _feed(self, tasks):
        try:
            self._send_tasks(tasks)
        except BaseException as e:  # (e.g. a MemoryError)
            self._feeder_error = e
            self._sending_to = None

    def _send_tasks(self, tasks):
        next_number = 0
        while True:
            with self._changed:
                while not (self._is_stopped or self._generation and (self._to_send or not (
                        self._no_more_tasks or len(self._unfinished) >= TASKS_PER_WORKER * self._count))):
                    self._changed.wait()
                if self._is_stopped:
                    return
                number = self._to_send.popleft() if self._to_send else None
                task = self._unfinished.get(number)
                generation = self._generation
                if task is not None:
                    self._sending_to = generation
            if task is None:
                try:
                    items = next(tasks)
                except BaseException as e:
                    with self._changed:
                        if not isinstance(e, StopIteration):
                            self._task_error = e
                        self._no_more_tasks = True
                        self._changed.notify_all()
                    continue
                with self._changed:
                    number = next_number
                    next_number += 1
                    task = self._unfinished[number] = _Task(items)
                    self._changed.notify_all()
                    generation = self._generation
                    if generation is None:  # it's being replaced, and gets all unfinished tasks after that
                        continue
                    self._sending_to = generation
            try:
                data = pickle.dumps((number, task.items, task.by_steps, tuple(task.lost_items)))
            except Exception as e:
                self._sending_to = None
                with self._changed:
                    del self._unfinished[number]
                    self._task_error = e
                    self._no_more_tasks = True
                    self._changed.notify_all()
                continue
            try:
                generation.task_writer.send_bytes(data)
            except (OSError, ValueError):
                pass  # the workers have ended; it's sent again to the new ones
            finally:
                self._sending_to = None

    ##### The main thread

    def imap(self, tasks):
        """Call the function for all of the tasks, and produce a Result for each of them in the same order.
        (If there is a match, but the tasks before it can't be completed, it's produced nevertheless.)"""
        tasks = iter(tasks)
        feeder = threading.Thread(target=self._feed, args=(tasks,), name="task_feeder", daemon=True)
        feeder.start()
        results = {}  # those which have arrived too early, by the number of their task
        next_number = 0
        match_deadline = None

        while True:
            with self._changed:
                # (without a timeout, Ctrl-C has no effect on Windows)
                while not self._unfinished and not self._no_more_tasks and not self._feeder_error:
                    self._changed.wait(0.5)
                if not self._unfinished:
                    break
            timeout = CHECK_INTERVAL
            if self._match:
                match_deadline = match_deadline or time.monotonic() + MATCH_TIMEOUT
                timeout = min(max(match_deadline - time.monotonic(), 0), timeout)
            generation = self._generation
            message = generation.receive(timeout)
            if message:
                kind, number, value = pickle.loads(message)
            else:
                if message is not None:  # nothing has arrived for a while
                    if self._match and time.monotonic() >= match_deadline:
                        yield self._match[1]
                        return
                    if self._feeder_error:
                        raise self._feeder_error
                    if generation.has_started or time.monotonic() - generation.start_time < START_TIMEOUT:
                        continue
                    generation.give_up_starting()
                if self._match:
                    yield self._match[1]
                    return
                # All of the workers have ended
                if self._replace_workers():
                    continue
                # There can't be any workers, so do everything here
                with self._changed:
                    self._is_stopped = True
                    self._changed.notify_all()
                feeder.join()  # (it's using the generator)
                yield from self._work_in_this_process(tasks, results, next_number)
                return

            if kind == READY:
                continue
            if kind == INITIALIZATION_ERROR:
                self._generation.initialization_errors.append(value)
                continue
            self._announce_start_failures()

            with self._changed:
                task = self._unfinished.pop(number, None)
                self._changed.notify_all()
            if task is None:
                continue
            if len(task.lost_items) < len(task.items):  # if at least something of it could be done
                self._has_progress = True
            results[number] = task, kind, value
            if kind == RESULT and self._is_match(value) and (not self._match or number < self._match[0]):
                self._match = number, self._make_result(task, value, False)
            while next_number in results:
                task, kind, value = results.pop(next_number)
                if kind == TASK_ERROR:
                    raise value
                next_number += 1
                yield self._make_result(task, value, True)

        if self._feeder_error or self._task_error:
            raise self._feeder_error or self._task_error

    @staticmethod
    def _make_result(task, value, is_in_order):
        lost_items = [(i, task.items[i], reason) for i, reason in sorted(task.lost_items.items())]
        return Result(value, lost_items, is_in_order)

    def _work_in_this_process(self, tasks, results, next_number):
        def remaining():
            while next_number in results or next_number in self._unfinished:
                yield self._unfinished.get(next_number)
            if not self._no_more_tasks:
                yield from map(_Task, tasks)
        for task in remaining():
            if task is None:
                task, kind, value = results.pop(next_number)
                if kind == TASK_ERROR:
                    raise value
            else:
                value = self._function(task.items)
            next_number += 1
            yield self._make_result(task, value, True)
        if self._task_error:
            raise self._task_error

    def _announce_start_failures(self):
        generation = self._generation
        failures = generation.start_failures + len(generation.initialization_errors)
        if failures > self._announced_start_failures:
            self._announced_start_failures = failures
            reason = generation.initialization_errors[0] if generation.initialization_errors else generation.start_error
            safe_print("\nWarning: {} of {} worker processes couldn't be started ({}). The search continues with fewer"
                       " of them.".format(failures, generation.count, reason), file=sys.stderr)

    def _replace_workers(self):
        """Replace all of the workers after at least one of them has crashed, or none could be started.

        Returns False if this isn't possible, and raises a PoolError if the work can't be continued.
        """
        with self._changed:
            old = self._generation
            self._generation = None
        if old.connection_error:
            old.close(wait=False)  # (some of them might not have ended)
        old.wait_for_end()
        while self._sending_to is old:
            old.unblock_feeder()

        if old.crashed or old.has_started and not old.initialization_errors:
            self._count = max(old.count - old.start_failures - len(old.initialization_errors), 1)
            self._handle_crash(old)
        elif old.initialization_errors:
            raise InitializationError(old.initialization_errors[0])
        else:
            if self._count == 1:
                safe_print("\nWarning: no worker process can be started ({}). The search continues in just one process."
                           .format(old.start_error), file=sys.stderr)
                return False
            self._count = max(self._count // 4, 1)
            safe_print("\nWarning: the worker processes can't be started ({}). Trying it with {} of them."
                       .format(old.start_error, self._count), file=sys.stderr)

        # Don't use "fork" while there are several threads, because the new process can inherit a lock from them
        method = multiprocessing.get_start_method()
        try:
            new = _Generation(multiprocessing.get_context("spawn" if method == "fork" else method),
                              self._count, True, self._functions, self._initargs)
        except (OSError, RuntimeError, MemoryError) as e:
            safe_print("\nWarning: no worker process can be started ({}). The search continues in just one process."
                       .format(e), file=sys.stderr)
            return False
        self._announced_start_failures = 0
        with self._changed:
            self._to_send = collections.deque(sorted(self._unfinished))
            self._generation = new
            self._changed.notify_all()
        return True

    def _handle_crash(self, generation):
        reasons = ", ".join(sorted({describe_exit_code(code) for _, code in generation.crashed}) or
                            ["the connection to it has failed: {}".format(generation.connection_error)])
        self._useless_restarts = 0 if self._has_progress else self._useless_restarts + 1
        self._has_progress = False
        if self._useless_restarts >= MAX_USELESS_RESTARTS:
            raise PoolError("The worker processes keep crashing ({}).".format(reasons))

        now = time.monotonic()
        if self._last_crash is not None and now - self._last_crash < FREQUENT_CRASHES:
            self._count = max(self._count * 3 // 4, 1)
        self._last_crash = now
        safe_print("\nWarning: a worker process has crashed ({}). What it was doing is done again by {} new worker{}."
                   .format(reasons, self._count, "" if self._count == 1 else "s"), file=sys.stderr)

        for index, code in generation.crashed:
            task = self._unfinished.get(generation.current_tasks[index])
            if task is None:  # it was waiting for a task
                continue
            task.crashes += 1
            item = generation.current_items[index]
            if task.by_steps and item >= 0:
                task.lost_items[item] = "it crashes the worker process ({})".format(describe_exit_code(code))
                if len(task.lost_items) > MAX_CRASHING_ITEMS:
                    raise PoolError("The worker processes keep crashing ({}).".format(reasons))
            elif task.crashes >= CRASHES_BEFORE_STEPS:
                task.by_steps = True

    @property
    def match(self):
        """The Result which contains the match, if there is one. It can be available here before imap() produces
        it, so this must be checked if e.g. the user interrupts the work."""
        return self._match and self._match[1]

    def close(self, wait=False):
        """End all of the workers; this can be called several times

        wait -- let them end on their own, which only makes sense if they have nothing left to do
        """
        with self._changed:
            self._is_stopped = True
            generation = self._generation
            self._generation = None
            self._changed.notify_all()
        if generation:
            generation.close(wait)
            deadline = time.monotonic() + 1
            while self._sending_to is generation and time.monotonic() < deadline:
                generation.unblock_feeder()
