const { Server } = require('socket.io');

let io = null;

const initializeWebSocket = (server) => {
  io = new Server(server, {
    cors: {
      origin: "*", // In production, specify your frontend URL
      methods: ["GET", "POST"]
    }
  });

  io.on('connection', (socket) => {
    
    // Join user to their personal room based on email
    socket.on('join-user-room', (userEmail) => {
      if (userEmail) {
        socket.join(`user-${userEmail}`); 
      }
    });

    // Join admin to admin room
    socket.on('join-admin-room', (adminEmail) => {
      if (adminEmail) {
        socket.join('admin-room');
      }
    });

    socket.on('disconnect', () => {
    });
  });

  return io;
};

const getIO = () => {
  if (!io) {
    throw new Error('WebSocket not initialized. Call initializeWebSocket first.');
  }
  return io;
};

// Function to emit status update to specific user
const emitStatusUpdate = (userEmail, submissionData) => {
  if (io) {
    io.to(`user-${userEmail}`).emit('submission-status-updated', {
      submissionId: submissionData.id,
      status: submissionData.status,
      paperTitle: submissionData.paperTitle,
      journalName: submissionData.journalName,
      updatedAt: submissionData.updatedAt
    });
  }
};

// Function to emit status update to all admins
const emitStatusUpdateToAdmins = (submissionData) => {
  if (io) {
    io.to('admin-room').emit('submission-status-updated', {
      submissionId: submissionData.id,
      status: submissionData.status,
      paperTitle: submissionData.paperTitle,
      journalName: submissionData.journalName,
      authorEmail: submissionData.authorEmail,
      updatedAt: submissionData.updatedAt
    });
  }
};

module.exports = {
  initializeWebSocket,
  getIO,
  emitStatusUpdate,
  emitStatusUpdateToAdmins
};
